import Foundation

// Negative: an unrelated Certificate type in a file that does not import the certificates module is not a site.
struct Certificate {
    init(pemEncoded: String) {}
}

let local = Certificate(pemEncoded: "not a swift-certificates call")
