import SwiftUI

/// Compatibility wrapper forwarding to `ConnectAIView` (Tab 2).
public struct OAuthConsentView: View {
    @Bindable public var viewModel: OAuthConsentViewModel
    public let container: AppContainer

    public init(viewModel: OAuthConsentViewModel, container: AppContainer) {
        self.viewModel = viewModel
        self.container = container
    }

    public var body: some View {
        ConnectAIView(viewModel: viewModel, container: container)
    }
}
