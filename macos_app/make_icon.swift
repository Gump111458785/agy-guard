import Cocoa

let outPath = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon_1024.png"
let size = 1024

let img = NSImage(size: NSSize(width: size, height: size))
img.lockFocus()

let rect = NSRect(x: 84, y: 84, width: 856, height: 856)
let rounded = NSBezierPath(roundedRect: rect, xRadius: 196, yRadius: 196)

// Same mark as the console and the menu bar symbol: a half-filled shield on navy
let navy = NSColor(srgbRed: 0.141, green: 0.220, blue: 0.420, alpha: 1.0)  // #24386B
navy.setFill()
rounded.fill()

// Shield path
let shield = NSBezierPath()
shield.move(to: NSPoint(x: 512, y: 810))
shield.curve(
    to: NSPoint(x: 750, y: 710),
    controlPoint1: NSPoint(x: 590, y: 760),
    controlPoint2: NSPoint(x: 675, y: 730)
)
shield.curve(
    to: NSPoint(x: 512, y: 215),
    controlPoint1: NSPoint(x: 750, y: 470),
    controlPoint2: NSPoint(x: 660, y: 310)
)
shield.curve(
    to: NSPoint(x: 274, y: 710),
    controlPoint1: NSPoint(x: 364, y: 310),
    controlPoint2: NSPoint(x: 274, y: 470)
)
shield.curve(
    to: NSPoint(x: 512, y: 810),
    controlPoint1: NSPoint(x: 349, y: 730),
    controlPoint2: NSPoint(x: 434, y: 760)
)
shield.close()

NSColor.white.setFill()
shield.fill()

// Right half open, with an even white rim
let inner = NSBezierPath()
inner.append(shield)
var shrink = AffineTransform(translationByX: 512, byY: 525)
shrink.scale(0.86)
shrink.translate(x: -512, y: -525)
inner.transform(using: shrink)
NSGraphicsContext.saveGraphicsState()
inner.addClip()
navy.setFill()
NSBezierPath(rect: NSRect(x: 512, y: 0, width: 512, height: 1024)).fill()
NSGraphicsContext.restoreGraphicsState()

img.unlockFocus()

guard
    let tiff = img.tiffRepresentation,
    let rep = NSBitmapImageRep(data: tiff),
    let png = rep.representation(using: .png, properties: [:])
else {
    fputs("Failed to render icon\n", stderr)
    exit(1)
}
try png.write(to: URL(fileURLWithPath: outPath))
