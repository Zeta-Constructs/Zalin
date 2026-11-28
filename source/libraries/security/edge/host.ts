/*

    security/edge/host.ts
    Subdomain parsing & socket-anchored client IP extraction

*/

import type { Server } from "bun";

// Types

export type ParsedHost =
    | { Kind: "apex" }
    | { Kind: "tunnel"; Subdomain: string }
    | { Kind: "invalid" };

// Constants

const LoopbackHosts = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const SocketLoopback = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);
const RequestIps = new WeakMap<Request, string>();

// Host & IP helpers

export function ParseSubdomain(Req: Request, BaseDomain: string): ParsedHost {
    let Raw = Req.headers.get("host");
    if (!Raw) {
        try {
            Raw = new URL(Req.url).host;
        } catch {
            return { Kind: "invalid" };
        }
    }
    if (!Raw) return { Kind: "invalid" };

    const Host = (Raw.startsWith("[")
        ? Raw.slice(0, Raw.indexOf("]") + 1)
        : (Raw.split(":")[0] ?? "")
    ).replace(/\.$/, "").toLowerCase();

    if (!Host) return { Kind: "invalid" };

    // Only allow loopback aliases to act as the apex host when running locally
    if (Host === BaseDomain || (BaseDomain === "localhost" && LoopbackHosts.has(Host))) {
        return { Kind: "apex" };
    }

    const Suffix = `.${BaseDomain}`;
    if (!Host.endsWith(Suffix)) {
        return { Kind: "invalid" };
    }

    const Sub = Host.slice(0, Host.length - Suffix.length);
    // Reject empty or nested subdomains (e.g. a.b.localhost) to prevent host confusion
    if (!Sub || Sub.includes(".")) {
        return { Kind: "invalid" };
    }

    return { Kind: "tunnel", Subdomain: Sub };
}

export function GetClientIp(
    Req: Request,
    Srv: { requestIP: Server<unknown>["requestIP"] } | null
): string {
    const Direct = Srv?.requestIP(Req)?.address;
    // Only trust forwarding headers when the direct socket is local
    if (Direct && SocketLoopback.has(Direct)) {
        const CfIp = Req.headers.get("cf-connecting-ip")?.trim();
        if (CfIp) return CfIp;

        const Xff = Req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
        if (Xff) return Xff;
    }

    return Direct ?? "unknown";
}

export function CacheRequestIp(Req: Request, Ip: string): void {
    RequestIps.set(Req, Ip);
}

export function ResolveRequestIp(
    Req: Request,
    Srv: { requestIP: Server<unknown>["requestIP"] } | null = null
): string {
    return RequestIps.get(Req) ?? GetClientIp(Req, Srv);
}

// End
