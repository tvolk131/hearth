import HearthCore
import SwiftUI

/// One explicitly saved public key per controller, environment, device and VM owner.
/// Neither pasted text nor a key's optional comment is stored as supplied.
struct GuestKeyStore {
  let defaults: UserDefaults
  private let key: String

  init(identity: ServerIdentity, owner: String, defaults: UserDefaults = .standard) {
    self.defaults = defaults
    key =
      "Hearth.guestPublicKey.\(identity.serverId).\(identity.environment).\(identity.deviceId).\(owner)"
  }

  var saved: String? { defaults.string(forKey: key).flatMap(GuestPublicKey.canonicalEd25519) }

  func save(_ value: String) {
    guard let canonical = GuestPublicKey.canonicalEd25519(value) else { return }
    defaults.set(canonical, forKey: key)
  }

  func forget() { defaults.removeObject(forKey: key) }
}

struct GuestKeyField: View {
  let store: GuestKeyStore
  let owner: String
  @Binding var value: String
  @State private var saved: String?

  var body: some View {
    Section("SSH access") {
      TextField("Ed25519 public key", text: $value, prompt: Text("ssh-ed25519 AAAA…"))
        .autocorrectionDisabled()
        .accessibilityIdentifier("guest-ssh-public-key")
      if let fingerprint = GuestPublicKey.fingerprint(value) {
        Text(fingerprint).font(.caption.monospaced()).textSelection(.enabled)
      } else {
        Text("Paste one line from a .pub file. Keep the private key on the connecting device.")
          .font(.callout).foregroundStyle(.secondary)
      }
      HStack {
        let canonical = GuestPublicKey.canonicalEd25519(value)
        if let saved {
          Button("Use Saved Key") { value = saved }
            .disabled(canonical == saved)
            .help(GuestPublicKey.fingerprint(saved) ?? "")
          Button("Forget") {
            store.forget()
            self.saved = nil
          }.help("Remove the saved key from this Mac. Existing VMs keep their access.")
        }
        Spacer()
        if canonical != nil && canonical != saved {
          Button(saved == nil ? "Save Key for \(owner)" : "Replace Saved Key for \(owner)") {
            store.save(value)
            self.saved = store.saved
          }.help("Save this public key on this Mac for new VMs with the same owner and controller.")
        } else if saved != nil && canonical == saved {
          Label("Saved for \(owner)", systemImage: "checkmark.circle")
            .foregroundStyle(.secondary)
        }
      }.controlSize(.small)
    }.onAppear { saved = store.saved }
  }
}
