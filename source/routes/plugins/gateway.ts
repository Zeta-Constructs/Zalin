/*

    plugins/gateway.ts
    per-IP rate limiting & subdomain request isolation

*/

import Elysia from "elysia";
import { Config } from "@/libraries/config";

import {
    CacheRequestIp,
    GetClientIp,
    IsAuthBlocked,
    ParseSubdomain,
    RateWindow
} from "@zalin/security";

import { TunnelService } from "@/services/tunnel";

// limits

const TrafficLimiter = new RateWindow(120, 10_000);

// plugin

export const Gateway = new Elysia({ name: "zalin:gateway" })
    .onRequest(({ request, server }) => {
        const ClientIp = GetClientIp(request, server);
        CacheRequestIp(request, ClientIp);

        if (IsAuthBlocked(ClientIp)) {
            return new Response("Too Many Auth Failures", {
                status: 429,
                headers: { "retry-after": "60" },
            });
        }

        if (!TrafficLimiter.Consume(ClientIp)) {
            return new Response("Too Many Requests", { status: 429 });
        }

        const Host = ParseSubdomain(request, Config.BaseDomain);

        switch (Host.Kind) {
            case "invalid":
                return new Response("Invalid Tunnel Host", { status: 400 });

            case "apex":
                return;

            case "tunnel": {
                const Session = TunnelService.LookupByHost(Host.Subdomain);
                if (!Session) return new Response("Tunnel Not Found", { status: 404 });

                if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
                    return TunnelService.ForwardWs(request, server, Session, ClientIp);
                }

                return TunnelService.ForwardHttp(request, Session, ClientIp);
            }
        }
    });

// end
