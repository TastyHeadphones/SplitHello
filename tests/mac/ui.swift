// Reads and clicks an app's window the way a person would:
//   ui dump <app>            every labelled element and where it is
//   ui click <app> <label>   a real mouse click on the middle of one
//   ui has <app> <text>      whether the window shows the text
//   ui close <app>           presses the window's close button
//   ui bar <app> [text]      what its menu bar item says, or whether it has the text
//   ui pick <app> <item>     chooses from the menu of its menu bar item
import AppKit
import ApplicationServices

func attribute(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
    var value: CFTypeRef?
    return AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success ? value : nil
}

func frame(_ element: AXUIElement) -> CGRect {
    var (at, size) = (CGPoint.zero, CGSize.zero)
    if let value = attribute(element, kAXPositionAttribute) { AXValueGetValue(value as! AXValue, .cgPoint, &at) }
    if let value = attribute(element, kAXSizeAttribute) { AXValueGetValue(value as! AXValue, .cgSize, &size) }
    return CGRect(origin: at, size: size)
}

typealias Found = (depth: Int, role: String, texts: [String], frame: CGRect)

func walk(_ element: AXUIElement, _ depth: Int = 0) -> [Found] {
    let names = [kAXTitleAttribute, kAXDescriptionAttribute, kAXValueAttribute]
    let texts = names.compactMap { attribute(element, $0) }.map { "\($0)" }.filter { !$0.isEmpty }
    let role = attribute(element, kAXRoleAttribute) as? String ?? "?"
    let children = attribute(element, kAXChildrenAttribute) as? [AXUIElement] ?? []
    return [(depth, role, texts, frame(element))] + (depth < 40 ? children.flatMap { walk($0, depth + 1) } : [])
}

func press(_ at: CGPoint) {
    for type in [CGEventType.mouseMoved, .leftMouseDown, .leftMouseUp] {
        CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: at, mouseButton: .left)?.post(tap: .cghidEventTap)
        usleep(80_000)
    }
}

let arguments = CommandLine.arguments
guard arguments.count >= 3,
    let app = NSWorkspace.shared.runningApplications.first(where: { $0.localizedName == arguments[2] })
else {
    print("not running")
    exit(2)
}
guard AXIsProcessTrusted() else {
    print("not allowed to read other apps' windows")
    exit(3)
}
let root = AXUIElementCreateApplication(app.processIdentifier)
let windows = attribute(root, kAXWindowsAttribute) as? [AXUIElement] ?? []
let found = windows.flatMap { walk($0) }

switch arguments[1] {
case "dump":
    for item in found {
        print(String(repeating: "  ", count: item.depth) + item.role, item.texts, item.frame)
    }
case "has":
    exit(found.contains { $0.texts.contains { $0.contains(arguments[3]) } } ? 0 : 1)
case "close":
    guard let window = windows.first, let button = attribute(window, kAXCloseButtonAttribute) else {
        print("no window")
        exit(1)
    }
    exit(AXUIElementPerformAction(button as! AXUIElement, kAXPressAction as CFString) == .success ? 0 : 1)
case "bar", "pick":
    guard let bar = attribute(root, kAXExtrasMenuBarAttribute),
        let item = (attribute(bar as! AXUIElement, kAXChildrenAttribute) as? [AXUIElement])?.first
    else {
        print("no menu bar item")
        exit(1)
    }
    if arguments[1] == "bar" {
        let texts = walk(item)[0].texts
        print(texts, frame(item))
        exit(arguments.count < 4 || texts.contains { $0.contains(arguments[3]) } ? 0 : 1)
    }
    // The press returns once the menu closes, or gives up waiting.
    AXUIElementSetMessagingTimeout(item, 1)
    AXUIElementPerformAction(item, kAXPressAction as CFString)
    usleep(500_000)
    let menu = walk(item)
    guard let choice = menu.first(where: { $0.texts.contains(arguments[3]) && $0.frame.width > 0 }) else {
        print("no", arguments[3], menu.flatMap { $0.texts })
        exit(1)
    }
    if arguments.count > 4 { // Time for a picture of it.
        let shot = Process()
        shot.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        shot.arguments = ["-x", arguments[4]]
        try? shot.run()
        shot.waitUntilExit()
    }
    press(CGPoint(x: choice.frame.midX, y: choice.frame.midY))
    print("picked", arguments[3])
case "click":
    guard let item = found.last(where: { $0.texts.contains(arguments[3]) && $0.frame.width > 0 }) else {
        print("no", arguments[3])
        exit(1)
    }
    app.activate()
    usleep(300_000)
    let at = CGPoint(x: item.frame.midX, y: item.frame.midY)
    press(at)
    print("clicked", arguments[3], at)
default:
    exit(2)
}
