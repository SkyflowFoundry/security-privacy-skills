# V17: WebRTC — Full Requirements

## Documentation Requirements

Document the WebRTC security strategy, including:
- Signaling channel authentication and encryption
- TURN server configuration and credential management
- Media stream consent and access control model
- ICE candidate filtering policy

## Requirements

### V17.1 — Connection Security

| ID | Level | Requirement |
|----|-------|------------|
| V17.1.1 | L1 | All WebRTC peer connections use DTLS-SRTP encryption |
| V17.1.2 | L1 | Signaling channels (WebSocket, HTTP) are authenticated and encrypted (TLS) |
| V17.1.3 | L1 | TURN server credentials are short-lived and scoped per session |
| V17.1.4 | L2 | STUN/TURN servers are hardened and access-controlled |

### V17.2 — Media Stream Security

| ID | Level | Requirement |
|----|-------|------------|
| V17.2.1 | L1 | Media streams (audio, video, screen share) require explicit user consent |
| V17.2.2 | L2 | ICE candidate filtering prevents leaking internal/private IP addresses |
| V17.2.3 | L2 | Data channels are encrypted and access-controlled |
| V17.2.4 | L3 | End-to-end encryption (Insertable Streams / SFrame) is implemented for media where required |

### V17.3 — Signaling Security

| ID | Level | Requirement |
|----|-------|------------|
| V17.3.1 | L1 | Signaling messages are validated and sanitized |
| V17.3.2 | L2 | Signaling server enforces room/session authorization |
| V17.3.3 | L3 | SDP (Session Description Protocol) content is validated to prevent injection |

## Verification Methods

- Verify DTLS-SRTP encryption on peer connections (browser WebRTC internals)
- Test TURN credential expiration and scope
- Verify ICE candidate filtering (check for private IP leakage)
- Test signaling channel authentication bypass
- Verify media stream consent UI
