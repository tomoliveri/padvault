import SwiftUI

struct AboutView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Why PadVault exists").font(.largeTitle.bold())
                Text("A hedge against an unlikely worst case.").font(.title3).foregroundStyle(.secondary)

                section(
                    "The bet everyone else makes",
                    "AES, ChaCha20, RSA, elliptic curves, Argon2 and SHA-2 are secure only because certain problems are believed to be too hard to solve in practice. None of that is proven. If P = NP — or if someone finds a practical algorithm for the specific problems these schemes rely on — the ciphertext you store today could be read later."
                )
                section(
                    "What PadVault does instead",
                    "A One-Time Pad is secure without any hardness assumption: if the key is truly random, as long as the data, kept secret and never reused, the ciphertext reveals nothing but its length — even to an attacker with unlimited computing power. PadVault adds one-time Wegman–Carter authentication and Shamir secret sharing, which are also information-theoretic. No hashes, no block ciphers, no key-derivation functions."
                )
                section(
                    "The price",
                    "Keys as large as your data. Keys that must be moved on physical media. A brand-new key every time you save. Hours of hardware-TRNG time for large vaults. This is a tool for a small amount of data you need protected even if the foundations of modern cryptography fail — not a replacement for FileVault or an encrypted disk image."
                )
                section(
                    "Honest limits",
                    "• Keys come from webcam sensor noise by default. Its entropy is estimated conservatively, but a hardware TRNG is stronger. macOS /dev/random is a CSPRNG and is only ever XORed in as a safety net, never used alone.\n• Flash media cannot guarantee that an overwritten key is physically gone.\n• While unlocked, plaintext is in RAM; macOS swap, hibernation images and app caches are protected only by computational encryption.\n• The OS, firmware and this app must be trustworthy. See docs/THREAT_MODEL.md."
                )
            }
            .padding(28)
            .frame(maxWidth: 720, alignment: .leading)
        }
        .navigationTitle("Why PadVault?")
    }

    private func section(_ title: String, _ body: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline)
            Text(body).fixedSize(horizontal: false, vertical: true)
        }
    }
}
