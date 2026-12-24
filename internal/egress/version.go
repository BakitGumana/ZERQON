package egress

// The sidecar image's container contract. The image is built once per host
// from containers/egress; when the proxy's flags, env contract or behavior
// change, the manager must rebuild it - an image that predates a change
// fails every campaign with an opaque "sidecar never became ready"
// (observed live: the manager passed -socks to an image built before the
// SOCKS5 port existed; the binary exited with "flag provided but not
// defined" and readiness never succeeded).
//
// The manager probes the image (docker run --rm image -version) and
// rebuilds automatically on a mismatch, so bumping WireVersion is the whole
// migration.

const WireVersion = "2"
