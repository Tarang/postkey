import SwiftUI

/// Compatibility wrapper forwarding to `HomeDashboardView` (Tab 1).
public struct PendingInboxView: View {
    @Bindable public var viewModel: ApprovalInboxViewModel
    public let container: AppContainer
    @State private var oauthVM: OAuthConsentViewModel
    @State private var freezeVM: PanicFreezeViewModel
    @State private var selectedTab: PostkeyTab = .home

    public init(viewModel: ApprovalInboxViewModel, container: AppContainer) {
        self.viewModel = viewModel
        self.container = container
        _oauthVM = State(initialValue: OAuthConsentViewModel(container: container))
        _freezeVM = State(initialValue: PanicFreezeViewModel(container: container))
    }

    public var body: some View {
        HomeDashboardView(
            inboxVM: viewModel,
            oauthVM: oauthVM,
            freezeVM: freezeVM,
            container: container,
            selectedTab: $selectedTab
        )
    }
}
