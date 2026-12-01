export interface ResolveUrlInput {
  forwardedProto?: string;
  protocol?: string;
  forwardedHost?: string;
  host?: string;
  publicOverride?: string;
  appUrl?: string;
  port?: number;
}

export function trimTrailingSlash(url: string): string {
  let out = String(url || '').trim();
  while (out.endsWith('/')) {
    out = out.slice(0, -1);
  }
  return out;
}

export function isLocalHostHeader(host: string): boolean {
  const clean = host.trim().toLowerCase();
  if (!clean) return false;
  const hostname = clean.startsWith('[')
    ? clean.slice(0, clean.indexOf(']') + 1)
    : clean.split(':')[0];

  if (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '0.0.0.0' ||
    hostname === '[::1]' ||
    hostname.endsWith('.local')
  ) {
    return true;
  }

  // Private LAN IPv4 ranges (RFC1918)
  if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname)) return true;
  if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(hostname)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}$/.test(hostname)) return true;

  return false;
}

export function resolveServerBaseUrls(input: ResolveUrlInput): {
  serverBaseUrl: string;
  fallbackServerUrl?: string;
} {
  const port = input.port || 3000;
  const publicOverride = trimTrailingSlash(input.publicOverride || '');
  const rawAppUrl =
    input.appUrl && input.appUrl !== 'MY_APP_URL' ? trimTrailingSlash(input.appUrl) : '';

  if (publicOverride) {
    const fallback = publicOverride.includes('ais-dev-')
      ? publicOverride.replace('ais-dev-', 'ais-pre-')
      : rawAppUrl && rawAppUrl !== publicOverride
        ? rawAppUrl
        : undefined;
    return {
      serverBaseUrl: publicOverride,
      fallbackServerUrl: fallback ? trimTrailingSlash(fallback) : undefined,
    };
  }

  const rawHost = input.forwardedHost || input.host || '';
  const host = rawHost.split(',')[0].trim();

  let primary = '';
  if (host) {
    const rawProto = input.forwardedProto || input.protocol || 'http';
    const candidateProto = rawProto.split(',')[0].trim().toLowerCase();
    // Cloud Run and hosted reverse proxies terminate TLS externally and often forward proto=http internally.
    // Force https:// for all non-local hosts (e.g., *.run.app or public domains).
    const proto = isLocalHostHeader(host)
      ? (candidateProto === 'https' ? 'https' : 'http')
      : 'https';
    primary = `${proto}://${host}`;
  } else if (rawAppUrl) {
    primary = rawAppUrl;
  } else {
    primary = `http://localhost:${port}`;
  }

  // Normalize non-local appUrl to https as well
  if (rawAppUrl && primary.includes('http://')) {
    try {
      const parsedApp = new URL(rawAppUrl);
      if (!isLocalHostHeader(parsedApp.host) && parsedApp.protocol === 'http:') {
        parsedApp.protocol = 'https:';
      }
      if (!host) {
        primary = trimTrailingSlash(parsedApp.toString());
      }
    } catch {
      // Ignore malformed APP_URL
    }
  }

  let fallback: string | undefined;
  if (primary.includes('ais-dev-')) {
    fallback = primary.replace('ais-dev-', 'ais-pre-');
  } else if (rawAppUrl && rawAppUrl !== primary) {
    fallback = rawAppUrl;
  }

  return {
    serverBaseUrl: trimTrailingSlash(primary),
    fallbackServerUrl: fallback ? trimTrailingSlash(fallback) : undefined,
  };
}
