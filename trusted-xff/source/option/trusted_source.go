package option

// TrustedSourceRule is one vendor rule of trusted_source_rules (see
// common/trustedsource and trusted-xff/README.md in the fanout
// repository). The first rule whose peers contain the TCP peer IP owns
// the connection and only its header (plus X-Forwarded-For when
// fallback_xff is set) is honoured. Peers must not be empty.
type TrustedSourceRule struct {
	// Header is the header carrying the client address
	// (CF-Connecting-IP, CloudFront-Viewer-Address, X-Real-IP, ...).
	Header string `json:"header"`
	// Peers are the edge ranges (CIDRs or single IPs) allowed to
	// assert Header. Must contain at least one entry.
	Peers []string `json:"peers"`
	// StripPort accepts "IP:port" / "[IPv6]:port" values
	// (CloudFront-Viewer-Address).
	StripPort bool `json:"strip_port,omitempty"`
	// FallbackXFF falls back to the rightmost valid, non-edge
	// X-Forwarded-For entry when Header is missing or invalid.
	FallbackXFF bool `json:"fallback_xff,omitempty"`
}
