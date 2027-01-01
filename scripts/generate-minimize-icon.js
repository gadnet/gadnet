#!/usr/bin/env node

const sharp = require('sharp');
const fs = require('fs');
const path = require('path');

const svgPath = path.join(__dirname, 'node_modules/lucide-static/icons/minimize.svg');
const iconsBase = path.join(__dirname, '../api/static/images/icons');

const sizes = [16, 18];

const darkStroke = '#1f2937';
const lightStroke = '#f9fafb';

async function generateIcon(svgContent, outputPath, size, strokeColor) {
    const modifiedSvg = svgContent.replace(/stroke="currentColor"/g, `stroke="${strokeColor}"`);

    await sharp(Buffer.from(modifiedSvg))
        .resize(size, size)
        .png()
        .toFile(outputPath);

    console.log(`  Created: ${path.basename(outputPath)} (${size}x${size})`);
}

async function main() {
    console.log('Generating minimize icons...');

    if (!fs.existsSync(svgPath)) {
        console.error(`SVG not found: ${svgPath}`);
        process.exit(1);
    }

    const svgContent = fs.readFileSync(svgPath, 'utf8');

    for (const size of sizes) {
        const sizeDir = path.join(iconsBase, String(size));

        if (!fs.existsSync(sizeDir)) {
            fs.mkdirSync(sizeDir, { recursive: true });
        }

        await generateIcon(
            svgContent,
            path.join(sizeDir, 'minimize.png'),
            size,
            darkStroke
        );

        await generateIcon(
            svgContent,
            path.join(sizeDir, 'minimize-light.png'),
            size,
            lightStroke
        );

        await generateIcon(
            svgContent,
            path.join(sizeDir, 'minimize-white.png'),
            size,
            lightStroke
        );
    }

    console.log('\nDone! Generated minimize icons for sizes:', sizes.join(', '));
}

main().catch(console.error);
