import Foundation
import Testing

@testable import HearthCore

@Suite("Controller contract")
struct ManagedContractTests {
    @Test func memberDashboardGeneratedByRust() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("tests/fixtures/managed-member.json"))
        let dashboard = try JSONDecoder().decode(DashboardResult.self, from: data)
        #expect(dashboard.identity.userId == "frank")
        #expect(dashboard.devices.isEmpty)
        #expect(dashboard.users.count == 1)
        #expect(dashboard.canCreateManagedVm)
        let vm = try #require(dashboard.vms.first)
        #expect(vm.vmId == 9201)
        #expect(dashboard.availableActions(for: vm).contains(.start))
        #expect(dashboard.sshCommand(for: vm) == "ssh ubuntu@10.10.0.201")
        #expect(!dashboard.operations.isEmpty)
    }
}
