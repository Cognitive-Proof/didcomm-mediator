//! Message types and problem codes.

pub const COORDINATE_MEDIATION: &str = "https://didcomm.org/coordinate-mediation/3.0";
pub const MEDIATE_REQUEST: &str = "https://didcomm.org/coordinate-mediation/3.0/mediate-request";
pub const MEDIATE_GRANT: &str = "https://didcomm.org/coordinate-mediation/3.0/mediate-grant";
pub const MEDIATE_DENY: &str = "https://didcomm.org/coordinate-mediation/3.0/mediate-deny";
pub const RECIPIENT_UPDATE: &str = "https://didcomm.org/coordinate-mediation/3.0/recipient-update";
pub const RECIPIENT_UPDATE_RESPONSE: &str =
    "https://didcomm.org/coordinate-mediation/3.0/recipient-update-response";
pub const RECIPIENT_QUERY: &str = "https://didcomm.org/coordinate-mediation/3.0/recipient-query";
pub const RECIPIENT: &str = "https://didcomm.org/coordinate-mediation/3.0/recipient";

pub const ROUTING: &str = "https://didcomm.org/routing/2.0";
pub const FORWARD: &str = "https://didcomm.org/routing/2.0/forward";

pub const MESSAGE_PICKUP: &str = "https://didcomm.org/messagepickup/3.0";
pub const STATUS_REQUEST: &str = "https://didcomm.org/messagepickup/3.0/status-request";
pub const STATUS: &str = "https://didcomm.org/messagepickup/3.0/status";
pub const DELIVERY_REQUEST: &str = "https://didcomm.org/messagepickup/3.0/delivery-request";
pub const DELIVERY: &str = "https://didcomm.org/messagepickup/3.0/delivery";
pub const MESSAGES_RECEIVED: &str = "https://didcomm.org/messagepickup/3.0/messages-received";
pub const LIVE_DELIVERY_CHANGE: &str = "https://didcomm.org/messagepickup/3.0/live-delivery-change";

pub const TRUST_PING_PROTOCOL: &str = "https://didcomm.org/trust-ping/2.0";
pub const TRUST_PING: &str = "https://didcomm.org/trust-ping/2.0/ping";
pub const TRUST_PING_RESPONSE: &str = "https://didcomm.org/trust-ping/2.0/ping-response";

pub const DISCOVER_FEATURES: &str = "https://didcomm.org/discover-features/2.0";
pub const DISCOVER_QUERIES: &str = "https://didcomm.org/discover-features/2.0/queries";
pub const DISCOVER_DISCLOSE: &str = "https://didcomm.org/discover-features/2.0/disclose";

pub const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";

/// Every protocol the mediator speaks, for Discover Features.
pub const PROTOCOLS: &[&str] = &[
    COORDINATE_MEDIATION,
    ROUTING,
    MESSAGE_PICKUP,
    TRUST_PING_PROTOCOL,
    DISCOVER_FEATURES,
];

/// The OOB goal code of the mediator's invitation.
pub const GOAL_MEDIATOR: &str = "mediator-provision";

/// Problem report codes.
pub mod problem {
    /// A pickup or recipient message from a DID that has no mediation grant.
    pub const NOT_GRANTED: &str = "e.p.req.not-granted";
    /// `live-delivery-change` sent over HTTP: live delivery needs a WebSocket.
    pub const LIVE_MODE_NOT_SUPPORTED: &str = "e.m.live-mode-not-supported";
    /// A message the mediator can't parse or doesn't handle.
    pub const BAD_MESSAGE: &str = "e.p.msg.bad-message";
    pub const UNSUPPORTED: &str = "e.p.msg.unsupported";
    /// A storage failure.
    pub const INTERNAL: &str = "e.p.me.internal";
}
