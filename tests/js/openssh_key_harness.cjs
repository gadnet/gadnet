const path = require('path');
const k = require(path.resolve(process.argv[2]));

(async () => {
    const ed = await k.generateKeyPair('desk laptop');
    const ec = await k.generateKeyPair('desk', { forceEcdsa: true });
    const session = {
        privateKey: ed.privateKey,
        certificate: 'ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t gadnet:x:1',
        knownHosts: 'gadnet-router ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBDt2LjsobCwBnSu0kYwo1zV2vgr3ER1aD9zkITIWi0D',
        user: 'admin',
        host: 'gadnet.lan',
        alias: 'gadnet-router',
        port: 22,
        validBefore: 1792000000,
        sourceAddress: '192.168.1.3',
    };
    const windows = k.buildLauncher({ ...session, os: 'windows' });
    const posix = k.buildLauncher({ ...session, os: 'posix' });
    let refused = '';
    try {
        k.buildLauncher({ ...session, os: 'posix', host: 'gadnet.lan; rm -rf /' });
    } catch (e) {
        refused = e.message;
    }
    process.stdout.write(JSON.stringify({ ed, ec, windows, posix, refused }));
})().catch((e) => { console.error(e); process.exit(1); });
