import JSZip from 'jszip';
import manifestRaw from '../../extension/manifest.json?raw';
import backgroundRaw from '../../extension/background.js?raw';
import popupHtmlRaw from '../../extension/popup.html?raw';
import popupJsRaw from '../../extension/popup.js?raw';
import readmeRaw from '../../extension/README.md?raw';

export interface ExtensionFileEntry {
  path: string;
  label: string;
  kind: 'text' | 'image';
  description: string;
  content?: string;
  iconUrl?: string;
  bytes: number;
}

export const EXTENSION_TEXT_FILES: ExtensionFileEntry[] = [
  {
    path: 'manifest.json',
    label: 'manifest.json',
    kind: 'text',
    description: 'Manifest V3 declaration, permissions, service worker, and popup wiring.',
    content: manifestRaw,
    bytes: new TextEncoder().encode(manifestRaw).length,
  },
  {
    path: 'background.js',
    label: 'background.js',
    kind: 'text',
    description: 'Service worker auditing cookies, observing URL tokens, managing DNR rules, and cleaning inactive cookies.',
    content: backgroundRaw,
    bytes: new TextEncoder().encode(backgroundRaw).length,
  },
  {
    path: 'popup.html',
    label: 'popup.html',
    kind: 'text',
    description: 'CSP-safe extension popup layout and stylesheet (zero inline JavaScript).',
    content: popupHtmlRaw,
    bytes: new TextEncoder().encode(popupHtmlRaw).length,
  },
  {
    path: 'popup.js',
    label: 'popup.js',
    kind: 'text',
    description: 'Safe DOM controller communicating with the MV3 background service worker.',
    content: popupJsRaw,
    bytes: new TextEncoder().encode(popupJsRaw).length,
  },
  {
    path: 'README.md',
    label: 'README.md',
    kind: 'text',
    description: 'Load unpacked instructions and explicit technical limitations.',
    content: readmeRaw,
    bytes: new TextEncoder().encode(readmeRaw).length,
  },
];

export const EXTENSION_ICON_FILES: ExtensionFileEntry[] = [
  {
    path: 'icons/icon16.png',
    label: 'icons/icon16.png',
    kind: 'image',
    description: 'Toolbar favicon (16×16 PNG).',
    iconUrl: '/extension/icons/icon16.png',
    bytes: 661,
  },
  {
    path: 'icons/icon48.png',
    label: 'icons/icon48.png',
    kind: 'image',
    description: 'Extensions management icon (48×48 PNG).',
    iconUrl: '/extension/icons/icon48.png',
    bytes: 1591,
  },
  {
    path: 'icons/icon128.png',
    label: 'icons/icon128.png',
    kind: 'image',
    description: 'Store & notification icon (128×128 PNG).',
    iconUrl: '/extension/icons/icon128.png',
    bytes: 3547,
  },
];

export const ALL_EXTENSION_FILES: ExtensionFileEntry[] = [
  ...EXTENSION_TEXT_FILES,
  ...EXTENSION_ICON_FILES,
];

export async function buildExtensionZipBlob(): Promise<Blob> {
  const zip = new JSZip();
  for (const file of EXTENSION_TEXT_FILES) {
    if (file.content !== undefined) {
      zip.file(file.path, file.content);
    }
  }
  for (const icon of EXTENSION_ICON_FILES) {
    if (!icon.iconUrl) continue;
    const response = await fetch(icon.iconUrl);
    if (!response.ok) {
      throw new Error(`Failed to load ${icon.path}`);
    }
    const buf = await response.arrayBuffer();
    zip.file(icon.path, buf);
  }
  return zip.generateAsync({ type: 'blob' });
}

export function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
