#!/usr/bin/env node

const fs = require('fs');
const path = require('path');

let sharp;
try {
    sharp = require('sharp');
} catch (e) {
    console.log('Installing sharp...');
    require('child_process').execSync('npm install sharp', { stdio: 'inherit' });
    sharp = require('sharp');
}

let lucideStaticPath;
try {
    lucideStaticPath = path.join(__dirname, 'node_modules', 'lucide-static');
    if (!fs.existsSync(lucideStaticPath)) {
        console.log('Installing lucide-static...');
        require('child_process').execSync('npm install lucide-static', { stdio: 'inherit' });
    }
} catch (e) {
    console.log('Error with lucide-static:', e.message);
}

const ICONS_DIR = path.join(__dirname, '..', 'api', 'static', 'images', 'icons');
const LUCIDE_ICONS_DIR = path.join(lucideStaticPath, 'icons');

console.log('Lucide icons path:', LUCIDE_ICONS_DIR);
console.log('Output icons path:', ICONS_DIR);

const ICONS = {
    'refresh': 'rotate-cw',
    'arrow-left': 'arrow-left',
    'users': 'users',
    'map': 'map',
    'settings': 'settings',
    'sun': 'sun',
    'moon': 'moon',
    'filter': 'filter',
    'edit': 'pencil',
    'link': 'link',
    'activity': 'activity',
    'clipboard': 'clipboard-list',
    'trash': 'trash-2',
    'plus': 'plus',
    'zoom-in': 'zoom-in',
    'zoom-out': 'zoom-out',
    'maximize': 'maximize',
    'target': 'target',
    'home': 'home',
    'lock': 'lock',
    'file': 'file',
    'shield': 'shield-check',
    'layout-dashboard': 'layout-dashboard',
    'key': 'key',
    'log-out': 'log-out',
    'grid': 'grid-3x3',
    'chevron-down': 'chevron-down',
    'x': 'x',
    'check': 'check',
    'alert-circle': 'alert-circle',
    'wifi': 'wifi',
    'shield-off': 'shield-off',
    'monitor': 'monitor',
    'laptop': 'laptop',
    'smartphone': 'smartphone',
    'tablet': 'tablet',
    'server': 'server',
    'hard-drive': 'hard-drive',
    'printer': 'printer',
    'camera': 'camera',
    'tv': 'tv',
    'speaker': 'speaker',
    'gamepad': 'gamepad-2',
    'watch': 'watch',
    'router': 'router',
    'network': 'network',
    'globe': 'globe',
    'clock': 'clock',
    'calendar': 'calendar',
    'bell': 'bell',
    'help-circle': 'help-circle',
    'info': 'info',
    'alert-triangle': 'alert-triangle',
    'circle-dot': 'circle-dot',
    'circle': 'circle',
    'square': 'square',
    'copy': 'copy',
    'download': 'download',
    'upload': 'upload',
    'save': 'save',
    'folder': 'folder',
    'eye': 'eye',
    'eye-off': 'eye-off',
    'search': 'search',
    'menu': 'menu',
    'more-vertical': 'more-vertical',
    'more-horizontal': 'more-horizontal',
    'external-link': 'external-link',
    'chevron-right': 'chevron-right',
    'chevron-left': 'chevron-left',
    'chevron-up': 'chevron-up',
    'play': 'play',
    'pause': 'pause',
    'stop': 'stop-circle',
    'power': 'power',
    'user': 'user',
    'user-plus': 'user-plus',
    'user-minus': 'user-minus',
    'user-check': 'user-check',
    'user-x': 'user-x',
    'zap': 'zap',
    'terminal': 'terminal',
    'code': 'code',
    'database': 'database',
    'cpu': 'cpu',
    'memory': 'memory-stick',
    'tag': 'tag',
    'scan-qr-code': 'scan-qr-code',
};

const CUSTOM_ICON_PATHS = {
    'certificate': '<path d="M13 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h10l5 5v4M14 3v6h6M7 8h3M7 12h5"/><circle cx="17" cy="16" r="3"/><path d="m15 18.3-1 4 3-1.5 3 1.5-1-4"/>',
    'user-shield': '<circle cx="9" cy="7" r="4"/><path d="M2 21v-2a6 6 0 0 1 6-6h2M17 12l5 2v4c0 3-5 5-5 5s-5-2-5-5v-4z"/>',
};
Object.keys(CUSTOM_ICON_PATHS).forEach((name) => { ICONS[name] = name; });
const SIZES = [16, 18, 24, 32];

const DARK_STROKE = '#1f2937';
const LIGHT_STROKE = '#f9fafb';

async function ensureDirectories() {
    for (const size of SIZES) {
        const dir = path.join(ICONS_DIR, String(size));
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
            console.log(`Created: ${dir}`);
        }
    }
}

async function convertIcon(ourName, lucideName, size, color, suffix = '') {
    const svgPath = path.join(LUCIDE_ICONS_DIR, `${lucideName}.svg`);

    if (!CUSTOM_ICON_PATHS[ourName] && !fs.existsSync(svgPath)) {
        console.log(`  SVG not found: ${lucideName}.svg`);
        return false;
    }

    let svgContent = CUSTOM_ICON_PATHS[ourName]
        ? `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${CUSTOM_ICON_PATHS[ourName]}</svg>`
        : fs.readFileSync(svgPath, 'utf8');

    svgContent = svgContent.replace(/stroke="currentColor"/g, `stroke="${color}"`);
    svgContent = svgContent.replace(/width="24"/, `width="${size}"`);
    svgContent = svgContent.replace(/height="24"/, `height="${size}"`);

    const outputPath = path.join(ICONS_DIR, String(size), `${ourName}${suffix}.png`);

    try {
        await sharp(Buffer.from(svgContent))
            .resize(size, size)
            .png()
            .toFile(outputPath);
        return true;
    } catch (e) {
        console.log(`  Error converting ${ourName}: ${e.message}`);
        return false;
    }
}

async function generateIcons() {
    console.log('='.repeat(60));
    console.log('GADNET Icon Generator (Node.js)');
    console.log('='.repeat(60));

    await ensureDirectories();

    const iconEntries = Object.entries(ICONS);
    const total = iconEntries.length;
    let success = 0;
    const failed = [];

    for (let i = 0; i < iconEntries.length; i++) {
        const [ourName, lucideName] = iconEntries[i];
        console.log(`\n[${i + 1}/${total}] Processing: ${ourName} (${lucideName})`);

        let iconSuccess = true;

        for (const size of SIZES) {
            const darkOk = await convertIcon(ourName, lucideName, size, DARK_STROKE);
            const lightOk = await convertIcon(ourName, lucideName, size, LIGHT_STROKE, '-light');

            if (darkOk) {
                console.log(`  ✓ ${size}x${size}`);
            } else {
                iconSuccess = false;
            }
        }

        if (iconSuccess) {
            success++;
        } else {
            failed.push(ourName);
        }
    }

    console.log('\n' + '='.repeat(60));
    console.log(`SUMMARY: ${success}/${total} icons generated successfully`);
    if (failed.length > 0) {
        console.log(`FAILED: ${failed.join(', ')}`);
    }
    console.log('='.repeat(60));
}

generateIcons().catch(console.error);
