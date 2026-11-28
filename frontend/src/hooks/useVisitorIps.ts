import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/endpoints';
import type { GeoIpInfo } from '../types/api';

const IP_LITERAL_REGEX = /^(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39})$/;

function extractValidIp(candidate: unknown): string | null {
  if (typeof candidate !== 'string') return null;
  const trimmed = candidate.trim();
  return IP_LITERAL_REGEX.test(trimmed) ? trimmed : null;
}

async function probeUrl(url: string, extractor: (res: Response) => Promise<string | null>): Promise<string | null> {
  try {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 3500);
    try {
      const res = await fetch(url, {
        method: 'GET',
        signal: controller.signal,
        cache: 'no-store',
      });
      if (!res.ok) return null;
      return await extractor(res);
    } finally {
      window.clearTimeout(timer);
    }
  } catch {
    return null;
  }
}

function probeJsonp(
  buildUrl: (callbackName: string) => string,
  extractor: (payload: unknown) => string | null,
  timeoutMs = 3500,
): Promise<string | null> {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return Promise.resolve(null);
  }

  return new Promise((resolve) => {
    const callbackName = `csmIpCb${Date.now()}${Math.floor(Math.random() * 100000)}`;
    let settled = false;
    let script: HTMLScriptElement | null = null;

    const cleanup = () => {
      window.clearTimeout(timer);
      delete (window as unknown as Record<string, unknown>)[callbackName];
      if (script && script.parentNode) {
        script.parentNode.removeChild(script);
      }
      script = null;
    };

    const finish = (value: string | null) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };

    const timer = window.setTimeout(() => finish(null), timeoutMs);

    (window as unknown as Record<string, unknown>)[callbackName] = (payload: unknown) => {
      try {
        finish(extractor(payload));
      } catch {
        finish(null);
      }
    };

    try {
      script = document.createElement('script');
      script.async = true;
      script.charset = 'gbk';
      script.referrerPolicy = 'no-referrer';
      script.src = buildUrl(callbackName);
      script.onerror = () => finish(null);
      const container = document.head || document.documentElement;
      if (!container) {
        finish(null);
        return;
      }
      container.appendChild(script);
    } catch {
      finish(null);
    }
  });
}

export function useVisitorIps(autoDetect = true) {
  const [ips, setIps] = useState<GeoIpInfo[]>([]);
  const [detecting, setDetecting] = useState(false);

  const detect = useCallback(async () => {
    setDetecting(true);
    try {
      const probeTasks: Array<Promise<string | null>> = [
        // Domestic-friendly JSONP probe (pconline ipJson.jsp lacks CORS headers for fetch)
        probeJsonp(
          (cb) => `https://whois.pconline.com.cn/ipJson.jsp?ip=&callback=${encodeURIComponent(cb)}`,
          (payload) => {
            const data = payload as { ip?: string } | null;
            return extractValidIp(data?.ip);
          },
        ),
        // Global-routed CORS probes
        probeUrl('https://api-ipv4.ip.sb/ip', async (res) => extractValidIp(await res.text())),
        probeUrl('https://api.ipify.org?format=json', async (res) => {
          const data = (await res.json()) as { ip?: string };
          return extractValidIp(data?.ip);
        }),
        probeUrl('https://api64.ipify.org?format=json', async (res) => {
          const data = (await res.json()) as { ip?: string };
          return extractValidIp(data?.ip);
        }),
        // Backend caller IP fallback
        api.network
          .getCallerIp()
          .then((info) => extractValidIp(info.ip))
          .catch(() => null),
      ];

      const rawResults = await Promise.all(probeTasks);
      const uniqueIps = Array.from(new Set(rawResults.filter((v): v is string => Boolean(v))));

      if (uniqueIps.length === 0) {
        setIps([]);
        return [];
      }

      const geoList = await api.network.lookupIpGeo(uniqueIps);
      setIps(geoList);
      return geoList;
    } finally {
      setDetecting(false);
    }
  }, []);

  useEffect(() => {
    if (autoDetect) {
      void detect();
    }
  }, [autoDetect, detect]);

  return { ips, detecting, detect };
}
