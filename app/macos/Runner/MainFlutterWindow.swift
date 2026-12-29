import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)
    // Exclude vault window contents from screenshots and screen-recording streams.
    self.sharingType = .none

    RegisterGeneratedPlugins(registry: flutterViewController)
    MacOsPlatformBridge.shared.register(with: flutterViewController, window: self)

    super.awakeFromNib()
  }
}
