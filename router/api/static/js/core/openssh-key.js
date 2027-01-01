'use strict';

(function (root) {
    const enc = new TextEncoder();

    function concat(parts) {
        const len = parts.reduce((n, p) => n + p.length, 0);
        const out = new Uint8Array(len);
        let off = 0;
        parts.forEach((p) => { out.set(p, off); off += p.length; });
        return out;
    }

    function u32(n) {
        return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
    }

    function sshString(data) {
        const bytes = typeof data === 'string' ? enc.encode(data) : data;
        return concat([u32(bytes.length), bytes]);
    }

    function sshMpint(bytes) {
        let i = 0;
        while (i < bytes.length - 1 && bytes[i] === 0) i += 1;
        let body = bytes.slice(i);
        if (body[0] & 0x80) body = concat([new Uint8Array([0]), body]);
        return sshString(body);
    }

    function b64(bytes) {
        let bin = '';
        for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
        return (typeof btoa === 'function' ? btoa(bin) : Buffer.from(bin, 'binary').toString('base64'));
    }

    function b64urlToBytes(text) {
        const norm = text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4);
        const bin = typeof atob === 'function' ? atob(norm) : Buffer.from(norm, 'base64').toString('binary');
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
        return out;
    }

    function wrap(text, width) {
        const lines = [];
        for (let i = 0; i < text.length; i += width) lines.push(text.slice(i, i + width));
        return lines;
    }

    function randomBytes(n) {
        const out = new Uint8Array(n);
        (root.crypto || globalThis.crypto).getRandomValues(out);
        return out;
    }

    function subtle() {
        const c = root.crypto || globalThis.crypto;
        if (!c || !c.subtle) throw new Error('WebCrypto is not available (an HTTPS page is required).');
        return c.subtle;
    }

    function privateKeyFile(publicBlob, privateFields, comment) {
        const check = randomBytes(4);
        let section = concat([check, check, ...privateFields, sshString(comment || '')]);
        let pad = 1;
        while (section.length % 8 !== 0) {
            section = concat([section, new Uint8Array([pad])]);
            pad += 1;
        }
        const body = concat([
            enc.encode('openssh-key-v1\0'),
            sshString('none'),
            sshString('none'),
            sshString(new Uint8Array(0)),
            u32(1),
            sshString(publicBlob),
            sshString(section),
        ]);
        return ['-----BEGIN OPENSSH PRIVATE KEY-----']
            .concat(wrap(b64(body), 70))
            .concat(['-----END OPENSSH PRIVATE KEY-----', ''])
            .join('\n');
    }

    async function ed25519(comment) {
        const s = subtle();
        const pair = await s.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
        const pub = new Uint8Array(await s.exportKey('raw', pair.publicKey));
        const pkcs8 = new Uint8Array(await s.exportKey('pkcs8', pair.privateKey));
        const seed = pkcs8.slice(pkcs8.length - 32);
        const type = 'ssh-ed25519';
        const blob = concat([sshString(type), sshString(pub)]);
        const priv = [sshString(type), sshString(pub), sshString(concat([seed, pub]))];
        return { type, blob, file: privateKeyFile(blob, priv, comment) };
    }

    async function ecdsaP256(comment) {
        const s = subtle();
        const pair = await s.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
        const q = new Uint8Array(await s.exportKey('raw', pair.publicKey));
        const jwk = await s.exportKey('jwk', pair.privateKey);
        const d = b64urlToBytes(jwk.d);
        const type = 'ecdsa-sha2-nistp256';
        const blob = concat([sshString(type), sshString('nistp256'), sshString(q)]);
        const priv = [sshString(type), sshString('nistp256'), sshString(q), sshMpint(d)];
        return { type, blob, file: privateKeyFile(blob, priv, comment) };
    }

    async function fingerprint(blob) {
        const digest = new Uint8Array(await subtle().digest('SHA-256', blob));
        return 'SHA256:' + b64(digest).replace(/=+$/, '');
    }

    async function generateKeyPair(comment, options) {
        const safeComment = String(comment || '').replace(/[^A-Za-z0-9 ._@:+-]/g, '').slice(0, 64);
        let made = null;
        if (!(options && options.forceEcdsa)) {
            try { made = await ed25519(safeComment); } catch (e) { made = null; }
        }
        if (!made) made = await ecdsaP256(safeComment);
        const line = made.type + ' ' + b64(made.blob) + (safeComment ? ' ' + safeComment : '');
        return {
            algorithm: made.type,
            privateKey: made.file,
            publicLine: line,
            fingerprint: await fingerprint(made.blob),
        };
    }

    const SAFE_HOST = /^[A-Za-z0-9.-]{1,253}$/;
    const SAFE_USER = /^[a-z_][a-z0-9_-]{0,31}$/;
    const SAFE_LINE = /^[A-Za-z0-9+/=@:. -]+$/;

    function checked(value, pattern, what) {
        const text = String(value || '');
        if (!pattern.test(text)) throw new Error('Unexpected ' + what + ' in the session answer.');
        return text;
    }

    function sshArgs(posix, s) {
        const q = posix ? (p) => '"$D/' + p + '"' : (p) => '"%D%\\' + p + '"';
        return [
            '-i ' + q('id'),
            '-o CertificateFile=' + q('id-cert.pub'),
            '-o IdentitiesOnly=yes',
            '-o IdentityAgent=none',
            '-o UserKnownHostsFile=' + q('known_hosts'),
            '-o StrictHostKeyChecking=yes',
            '-o HostKeyAlias=' + s.alias,
            '-o HostKeyAlgorithms=ssh-ed25519',
            '-o PasswordAuthentication=no',
            '-o KbdInteractiveAuthentication=no',
            '-o ForwardAgent=no',
            '-o ForwardX11=no',
            '-p ' + s.port,
            s.user + '@' + s.host,
        ].join(' ');
    }

    function buildLauncher(session) {
        const s = {
            user: checked(session.user, SAFE_USER, 'account'),
            host: checked(session.host, SAFE_HOST, 'host name'),
            alias: checked(session.alias, SAFE_HOST, 'host alias'),
            port: String(parseInt(session.port, 10) || 22),
        };
        const certFields = String(session.certificate || '').trim().split(/\s+/);
        const cert = checked(certFields.slice(0, 2).join(' '), SAFE_LINE, 'certificate');
        const known = checked(String(session.knownHosts || '').trim(), SAFE_LINE, 'host key');
        const keyLines = String(session.privateKey || '').trim().split('\n');
        keyLines.forEach((l) => checked(l, /^[A-Za-z0-9+/= -]+$/, 'private key'));
        const until = new Date(Number(session.validBefore) * 1000).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
        const from = String(session.sourceAddress || '').replace(/[^0-9.]/g, '');
        const stamp = until.replace(/[^0-9]/g, '').slice(0, 12);

        if (session.os === 'windows') {
            const echo = (lines) => lines.map((l) => 'echo ' + l).join('\r\n');
            const content = [
                '@echo off',
                'setlocal EnableExtensions DisableDelayedExpansion',
                'rem GADNET temporary SSH session as ' + s.user + ' - valid until ' + until + ',',
                'rem only from ' + from + '. Anyone holding this file can sign in from that address until then.',
                'title GADNET SSH - ' + s.user + '@' + s.host,
                'set "SSHEXE=%SystemRoot%\\System32\\OpenSSH\\ssh.exe"',
                'if exist "%SSHEXE%" goto have_ssh',
                'set "SSHEXE=ssh"',
                'where ssh >nul 2>nul && goto have_ssh',
                'echo The OpenSSH client is not installed: Settings ^> Apps ^> Optional features ^> OpenSSH Client.',
                'pause',
                'exit /b 1',
                ':have_ssh',
                'set "D=%TEMP%\\gadnet-ssh-%RANDOM%%RANDOM%%RANDOM%"',
                'mkdir "%D%" || exit /b 1',
                'icacls "%D%" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" >nul',
                '> "%D%\\id" (',
                echo(keyLines),
                ')',
                '> "%D%\\id-cert.pub" echo ' + cert,
                '> "%D%\\known_hosts" echo ' + known,
                'icacls "%D%\\id" /inheritance:r /grant:r "%USERNAME%:F" >nul',
                '"%SSHEXE%" ' + sshArgs(false, s),
                'set "RC=%ERRORLEVEL%"',
                'rmdir /s /q "%D%"',
                'if not "%RC%"=="0" pause',
                'exit /b %RC%',
                '',
            ].join('\r\n');
            return {
                filename: 'gadnet-ssh-' + s.user + '-' + stamp + '.cmd',
                content,
                mime: 'application/octet-stream',
            };
        }
        const content = [
            '#!/bin/sh',
            '# GADNET temporary SSH session as ' + s.user + ' - valid until ' + until + ',',
            '# only from ' + from + '. Anyone holding this file can sign in from that address until then.',
            'set -eu',
            'umask 077',
            'D=$(mktemp -d "${TMPDIR:-/tmp}/gadnet-ssh.XXXXXX")',
            "trap 'rm -rf \"$D\"' EXIT INT TERM HUP",
            "cat > \"$D/id\" <<'GADNET_KEY'",
            keyLines.join('\n'),
            'GADNET_KEY',
            "cat > \"$D/id-cert.pub\" <<'GADNET_CERT'",
            cert,
            'GADNET_CERT',
            "cat > \"$D/known_hosts\" <<'GADNET_HOST'",
            known,
            'GADNET_HOST',
            'ssh ' + sshArgs(true, s) + ' "$@"',
            '',
        ].join('\n');
        return {
            filename: 'gadnet-ssh-' + s.user + '-' + stamp + '.sh',
            content,
            mime: 'application/x-sh',
        };
    }

    const api = { generateKeyPair, buildLauncher, privateKeyFile, sshString, b64 };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    else root.GadnetOpenSSH = api;
})(typeof self !== 'undefined' ? self : this);
