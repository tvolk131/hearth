import CryptoKit
import Darwin
import Foundation

/// Assigned by the controller. An address is not evidence of a route from this Mac.
public struct GuestAccess: Codable, Hashable, Sendable {
    public let vmId: UInt16
    public let address: String
    public let username: String

    public init(vmId: UInt16, address: String, username: String) {
        self.vmId = vmId
        self.address = address
        self.username = username
    }

    enum CodingKeys: String, CodingKey { case vmId = "vm_id", address, username }

    /// Only a plain account name and a literal IP can enter a copied shell command.
    public var sshCommand: String? {
        var ipv4 = in_addr()
        var ipv6 = in6_addr()
        guard DraftValidation.isValidUserId(username), !address.utf8.contains(0),
              inet_pton(AF_INET, address, &ipv4) == 1 || inet_pton(AF_INET6, address, &ipv6) == 1
        else { return nil }
        return "ssh \(username)@\(address)"
    }
}

extension DashboardResult {
    public func sshCommand(for vm: Vm) -> String? {
        guard backend == .managed, identity.role.isRecognized, Permissions(identity: identity).canManage(vm),
              [.running, .stopped].contains(vm.state), vms.contains(vm), isManagedVm(vm.vmId),
              !importedVms.contains(where: { $0.vm.vmId == vm.vmId }) else { return nil }
        let matches = guestAccess.filter { $0.vmId == vm.vmId }
        return matches.count == 1 ? matches.first?.sshCommand : nil
    }
}

extension GuestPublicKey {
    public static func fingerprint(_ input: String) -> String? {
        guard let key = canonicalEd25519(input),
              let blob = Data(base64Encoded: String(key.dropFirst("ssh-ed25519 ".count))) else { return nil }
        let digest = Data(SHA256.hash(data: blob)).base64EncodedString()
        return "SHA256:" + digest.trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }
}
