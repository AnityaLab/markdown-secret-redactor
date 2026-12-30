#!/usr/bin/env node
/**
 * Zero-Dependency CJS Bundler for Markdown Secret Redactor
 * Bundles plugin/src/*.js into a single mobile-compatible plugin/main.js
 * and stages exact Obsidian release assets into ../release_assets/.
 *
 * Brand: AnityaLab (Zhiyang Guo / 无常) | https://anitya.fun
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.join(__dirname, 'src');
const OUT_MAIN = path.join(__dirname, 'main.js');
const RELEASE_DIR = path.resolve(__dirname, '..', 'release_assets');

const MODULE_ORDER = [
  'detectors',
  'ed25519',
  'licenseVerifier',
  'reportExporter',
  'pluginCore'
];

function stripUseStrict(code) {
  return code.replace(/^\s*['"]use strict['"];?\r?\n?/, '');
}

function buildBundle() {
  const parts = [];
  parts.push(`/*
 * Markdown Secret Redactor v1.0.0 — Single-File Offline Bundle
 * 100% Offline | Mobile Compatible (isDesktopOnly: false) | Zero Telemetry
 * Author: AnityaLab (Zhiyang Guo / 无常) | https://anitya.fun
 * License: MIT
 */
'use strict';

(function (hostRequire, hostModule) {
  const __modules = Object.create(null);
  const __cache = Object.create(null);

  function __require(id) {
    if (id === 'obsidian') {
      return hostRequire('obsidian');
    }
    const normalized = id.replace(/\\.js$/, '');
    if (Object.prototype.hasOwnProperty.call(__cache, normalized)) {
      return __cache[normalized].exports;
    }
    if (!Object.prototype.hasOwnProperty.call(__modules, normalized)) {
      throw new Error('Markdown Secret Redactor: unsupported module "' + id + '"');
    }
    const mod = { exports: {} };
    __cache[normalized] = mod;
    __modules[normalized](mod, mod.exports, __require);
    return mod.exports;
  }
`);

  for (const name of MODULE_ORDER) {
    const filePath = path.join(SRC_DIR, `${name}.js`);
    const raw = fs.readFileSync(filePath, 'utf8');
    const body = stripUseStrict(raw).trimEnd();
    parts.push(`  __modules['./${name}'] = function (module, exports, require) {\n${body}\n  };\n`);
  }

  parts.push(`  hostModule.exports = __require('./pluginCore');
})(require, module);
`);

  const bundle = parts.join('\n');
  fs.writeFileSync(OUT_MAIN, bundle, 'utf8');

  fs.mkdirSync(RELEASE_DIR, { recursive: true });
  const assets = ['main.js', 'manifest.json', 'styles.css', 'versions.json'];
  for (const asset of assets) {
    fs.copyFileSync(path.join(__dirname, asset), path.join(RELEASE_DIR, asset));
  }

  const sizeBytes = Buffer.byteLength(bundle, 'utf8');
  console.log(`Built ${path.relative(process.cwd(), OUT_MAIN)} (${sizeBytes} bytes)`);
  console.log(`Staged release assets (${assets.join(', ')}) -> ${path.relative(process.cwd(), RELEASE_DIR)}`);
}

buildBundle();
