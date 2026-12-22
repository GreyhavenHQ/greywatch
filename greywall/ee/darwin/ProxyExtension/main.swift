import Foundation
import NetworkExtension

// Entry point for the system extension. Hands control to NetworkExtension,
// which instantiates the provider class declared in Info.plist.
autoreleasepool {
    NEProvider.startSystemExtensionMode()
}

dispatchMain()
