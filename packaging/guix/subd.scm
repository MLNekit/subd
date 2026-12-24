;;; subd - self-hosted subscription service for VPN proxy pools
;;; NOTE: cargo-build-system needs the crate inputs mapped; the list below is
;;; a template (see `guix import crate subd` to generate it). It is also stale
;;; after dependency changes: yaml_serde (Clash YAML input) has no entry yet.

(define-public subd
  (package
    (name "subd")
    (version "1.1.0")
    (source
     (origin
       (method git-fetch)
       (uri (git-reference
             (url "https://github.com/MLNekit/subd")
             (commit (string-append "v" version))))
       (file-name (git-file-name name version))
       (sha256 (base32 "0f7pxi8abpknvsr06shgccwibadij1xlv17xclkar34z1dr75pzr"))))
    (build-system cargo-build-system)
    (arguments
     `(#:cargo-inputs (("rust-serde" ,rust-serde-1)
                       ("rust-serde-json" ,rust-serde-json-1)
                       ("rust-ureq" ,rust-ureq-2)
                       ("rust-base64" ,rust-base64-0.22)
                       ("rust-ctrlc" ,rust-ctrlc-3))))
    (home-page "https://github.com/MLNekit/subd")
    (synopsis "Self-hosted subscription service for VPN proxy pools")
    (description "Aggregates public proxy subscriptions, deduplicates and
verifies nodes through Xray, and serves the working set in several client
formats from one small binary.")
    (license license:expat)))
