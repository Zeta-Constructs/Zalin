/*

    libraries/_definitions/edge.ts
    Consolidated exports for host parsing, header hygiene & rate limiting

*/

export {
    BuildForwardHeaders,
    HopByHopHeaders,
    SanitizeSetCookie,
} from "@/libraries/security/edge/headers";

export {
    CacheRequestIp,
    GetClientIp,
    ParseSubdomain,
    ResolveRequestIp,
    type ParsedHost,
} from "@/libraries/security/edge/host";

export {
    IsAuthBlocked,
    RateWindow,
    RecordAuthFailure,
} from "@/libraries/security/edge/ratelimit";

// End
