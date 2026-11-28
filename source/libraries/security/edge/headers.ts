/*

    security/edge/headers.ts
    Inbound forwarding-header hygiene & Set-Cookie isolation helpers

*/

// Header sets

export const HopByHopHeaders = new Set([
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
]);

const UntrustedProxyHeaders = new Set([
    "x-tunnel-auth",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "forwarded",
    "cf-connecting-ip",
    "true-client-ip",
]);

// Forwarding helpers

export function BuildForwardHeaders(
    Req: Request,
    ClientIp: string,
    Scheme: string,
    StripExtra?: ReadonlySet<string>
): [string, string][] {
    const HeadersOut: [string, string][] = [];

    // Drop hop-by-hop and client-spoofable proxy headers before relaying to workers
    for (const [K, V] of Req.headers) {
        const Lower = K.toLowerCase();
        if (
            HopByHopHeaders.has(Lower)
            || UntrustedProxyHeaders.has(Lower)
            || StripExtra?.has(Lower)
        ) {
            continue;
        }
        HeadersOut.push([K, V]);
    }

    HeadersOut.push(["x-forwarded-for", ClientIp]);
    HeadersOut.push(["x-forwarded-proto", Scheme]);
    const EdgeHost = Req.headers.get("host");
    if (EdgeHost) {
        HeadersOut.push(["x-forwarded-host", EdgeHost]);
    }

    return HeadersOut;
}

export function SanitizeSetCookie(RawCookie: string, TunnelHost: string): string {
    const Parts = RawCookie.split(";");
    if (Parts.length <= 1) return RawCookie;

    const NameValue = Parts[0]!;
    const AllowedHost = TunnelHost.toLowerCase();
    const SafeAttrs: string[] = [];

    for (let I = 1; I < Parts.length; I++) {
        const Attr = Parts[I]!.trim();
        if (!Attr) continue;

        if (/^domain\s*=/i.test(Attr)) {
            const EqIdx = Attr.indexOf("=");
            const RawDomain = Attr.slice(EqIdx + 1)
                .trim()
                .replace(/^["']|["']$/g, "")
                .replace(/^\./, "")
                .toLowerCase();

            // Strip broad or foreign Domain attributes so tunnels cannot toss cookies across subdomains
            if (RawDomain !== AllowedHost) {
                continue;
            }
        }

        SafeAttrs.push(Attr);
    }

    return SafeAttrs.length > 0 ? `${NameValue}; ${SafeAttrs.join("; ")}` : NameValue;
}

// End
