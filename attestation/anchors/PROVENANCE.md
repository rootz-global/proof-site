# Where this anchor came from

`nvidia-corim-signing-root.pem` — the trust anchor our RIM chain validation pins.

Fetched 2026-11-12 from NVIDIA's own verifier, not from a RIM manifest:

    https://raw.githubusercontent.com/NVIDIA/nvtrust/main/guest_tools/\
    gpu_verifiers/local_gpu_verifier/src/verifier/certs/verifier_RIM_root.pem

    subject = C=US, O=NVIDIA, CN=NVIDIA CoRIM signing Root CA
    issuer  = C=US, O=NVIDIA, CN=NVIDIA CoRIM signing Root CA   (self-signed)
    sha256  = 12:97:7B:51:15:AC:B0:38:11:79:27:9F:FF:EB:5A:8C:4D:26:49:71:EB:B3:22:98:02:3A:46:5F:A4:1D:F5:D1

The same file also ships at
`guest_tools/attestation_sdk/src/nv_attestation_sdk/verifiers/nv_switch_verifier/certs/verifier_RIM_root.pem`.

## Why this file exists at all

The chain we validate is carried INSIDE the manifest: leaf -> L3 -> GB1XX CA ->
self-signed CoRIM signing Root CA, all four in the XML-DSig KeyInfo. So a pin
transcribed from a manifest is circular — a forger who mints all four
certificates also mints the root, and "it matches the pin" collapses to "it
matches itself."

The pin has to come from somewhere NVIDIA published that is NOT the artifact
under test. This file is that somewhere. `test.mjs` asserts the constant in
`rim.mjs` equals the fingerprint of THIS file, so the anchor is checked against
an independent source on every run rather than asserted in a comment.

This is a weaker anchor than a signed, versioned distribution would be: it is a
file in a public GitHub repository, fetched over TLS, pinned by us at a known
date. It is not countersigned by NVIDIA out of band. That is the honest
strength of this link, and it is the reason the depth ladder tops out where it
does.
