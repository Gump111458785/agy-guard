import Cocoa

let outPath = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon_1024.png"
let size = 1024

let img = NSImage(size: NSSize(width: size, height: size))
img.lockFocus()

let rect = NSRect(x: 84, y: 84, width: 856, height: 856)
let rounded = NSBezierPath(roundedRect: rect, xRadius: 196, yRadius: 196)

// Background gradient (deep slate -> ocean tint)
let bgGrad = NSGradient(
    starting: NSColor(srgbRed: 0.04, green: 0.08, blue: 0.16, alpha: 1.0),
    ending: NSColor(srgbRed: 0.06, green: 0.19, blue: 0.28, alpha: 1.0)
)!
bgGrad.draw(in: rounded, angle: 45)

// Subtle border glow
NSColor(srgbRed: 0.22, green: 0.74, blue: 0.97, alpha: 0.55).setStroke()
rounded.lineWidth = 14
rounded.stroke()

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

let shieldGrad = NSGradient(
    starting: NSColor(srgbRed: 0.06, green: 0.65, blue: 0.91, alpha: 1.0),
    ending: NSColor(srgbRed: 0.13, green: 0.77, blue: 0.37, alpha: 1.0)
)!
shieldGrad.draw(in: shield, angle: 135)

// Checkmark inside shield
let check = NSBezierPath()
check.move(to: NSPoint(x: 398, y: 505))
check.line(to: NSPoint(x: 482, y: 418))
check.line(to: NSPoint(x: 640, y: 600))
check.lineWidth = 64
check.lineCapStyle = .round
check.lineJoinStyle = .round
NSColor(srgbRed: 0.03, green: 0.07, blue: 0.12, alpha: 0.92).setStroke()
check.stroke()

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
