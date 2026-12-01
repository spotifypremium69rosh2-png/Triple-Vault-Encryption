import JSZip from 'jszip';
import path from 'node:path';

export interface VaultAppBundle {
  format: 'html-v1' | 'bundle-v1';
  entryHtmlPath: string;
  entryHtml: string;
  assets: Record<string, { mimeType: string; base64: string }>;
}

const MIME_MAP: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.otf': 'font/otf',
  '.wasm': 'application/wasm',
  '.txt': 'text/plain; charset=utf-8',
};

export function inferMimeType(filename: string): string {
  const ext = path.posix.extname(filename.toLowerCase());
  return MIME_MAP[ext] || 'application/octet-stream';
}

function normalizeZipPath(rawPath: string): string {
  const cleaned = rawPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!cleaned || cleaned.startsWith('/') || cleaned.includes('..') || cleaned.includes('\0')) {
    throw new Error(`Unsafe ZIP entry path rejected: ${rawPath}`);
  }
  return cleaned;
}

function decodeHtmlBuffer(buffer: Buffer): string {
  if (buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) {
    return buffer.subarray(3).toString('utf8');
  }
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) {
    return buffer.subarray(2).toString('utf16le');
  }
  if (buffer.length >= 2 && buffer[0] === 0xfe && buffer[1] === 0xff) {
    const swapped = Buffer.from(buffer.subarray(2));
    swapped.swap16();
    return swapped.toString('utf16le');
  }
  return buffer.toString('utf8');
}

export async function parseApplicationUpload(
  filename: string,
  buffer: Buffer
): Promise<{ packageType: 'html' | 'zip'; bundle: VaultAppBundle }> {
  if (!buffer || buffer.length === 0) {
    throw new Error('Uploaded file is empty');
  }
  const lower = filename.toLowerCase();

  if (lower.endsWith('.html') || lower.endsWith('.htm')) {
    const html = decodeHtmlBuffer(buffer);
    if (!html.trim()) {
      throw new Error('Uploaded HTML file contains no content');
    }
    return {
      packageType: 'html',
      bundle: {
        format: 'html-v1',
        entryHtmlPath: path.posix.basename(filename),
        entryHtml: html,
        assets: {},
      },
    };
  }

  if (lower.endsWith('.zip')) {
    const zip = await JSZip.loadAsync(buffer);
    const entries = Object.values(zip.files).filter((entry) => !entry.dir);
    if (entries.length === 0) {
      throw new Error('ZIP package contains no files');
    }

    const fileMap: Record<string, Buffer> = {};
    for (const entry of entries) {
      const norm = normalizeZipPath(entry.name);
      // Ignore macOS metadata artifacts
      if (norm.startsWith('__MACOSX/') || path.posix.basename(norm) === '.DS_Store') {
        continue;
      }
      fileMap[norm] = await entry.async('nodebuffer');
    }

    const paths = Object.keys(fileMap);
    if (paths.length === 0) {
      throw new Error('ZIP package contains no usable application files');
    }

    // Prefer root index.html, then shortest path index.html, then any .html/.htm
    let entryHtmlPath = paths.find((p) => p.toLowerCase() === 'index.html');
    if (!entryHtmlPath) {
      const htmlCandidates = paths
        .filter((p) => p.toLowerCase().endsWith('.html') || p.toLowerCase().endsWith('.htm'))
        .sort((a, b) => a.split('/').length - b.split('/').length || a.length - b.length);
      entryHtmlPath = htmlCandidates[0];
    }

    if (!entryHtmlPath) {
      throw new Error('ZIP package must contain at least one HTML entry file (e.g., index.html)');
    }

    const entryHtml = fileMap[entryHtmlPath].toString('utf8');
    const assets: Record<string, { mimeType: string; base64: string }> = {};
    for (const [assetPath, assetBuf] of Object.entries(fileMap)) {
      if (assetPath === entryHtmlPath) continue;
      assets[assetPath] = {
        mimeType: inferMimeType(assetPath),
        base64: assetBuf.toString('base64'),
      };
    }

    return {
      packageType: 'zip',
      bundle: {
        format: 'bundle-v1',
        entryHtmlPath,
        entryHtml,
        assets,
      },
    };
  }

  throw new Error('Unsupported file format. Upload an .html, .htm, or .zip package.');
}

export function serializeBundle(bundle: VaultAppBundle): Buffer {
  return Buffer.from(JSON.stringify(bundle), 'utf8');
}

export function deserializeBundle(buf: Buffer): VaultAppBundle {
  const parsed = JSON.parse(buf.toString('utf8')) as VaultAppBundle;
  if (!parsed || typeof parsed.entryHtml !== 'string' || typeof parsed.assets !== 'object') {
    throw new Error('Invalid decrypted application bundle structure');
  }
  return parsed;
}
