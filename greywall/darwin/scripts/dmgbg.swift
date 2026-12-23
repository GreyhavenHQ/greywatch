// Renders the DMG window background: a dark panel with an arrow pointing from
// the app icon toward the Applications drop-target, plus install copy.
// Usage: swift dmgbg.swift <out.png>  (600x400 sRGB PNG)
import AppKit

let outPath = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "dmg-background.png"
let W = 600, H = 400
let cs = CGColorSpace(name: CGColorSpace.sRGB)!

guard let ctx = CGContext(
    data: nil, width: W, height: H, bitsPerComponent: 8, bytesPerRow: 0,
    space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
) else { fatalError("could not create context") }

let fw = CGFloat(W), fh = CGFloat(H)

// Background gradient (top lighter -> bottom darker).
let grad = CGGradient(colorsSpace: cs, colors: [
    CGColor(red: 0.15, green: 0.16, blue: 0.20, alpha: 1),
    CGColor(red: 0.08, green: 0.09, blue: 0.11, alpha: 1),
] as CFArray, locations: [0, 1])!
ctx.drawLinearGradient(grad, start: CGPoint(x: 0, y: fh), end: CGPoint(x: 0, y: 0), options: [])

// Icons sit (top-left coords) at app=(150,205), Applications=(450,205).
// CoreGraphics is bottom-left, so the icon centerline is at y = H - 205.
let accent = CGColor(red: 0.36, green: 0.80, blue: 0.60, alpha: 1)
let cy = fh - 205            // arrow vertical center, aligned with the icons
let x0: CGFloat = 235        // arrow start (right edge of the app icon)
let x1: CGFloat = 365        // arrow end (left edge of the Applications icon)
let shaftH: CGFloat = 10
let headW: CGFloat = 34
let headH: CGFloat = 30

ctx.setFillColor(accent)
// Shaft.
ctx.fill(CGRect(x: x0, y: cy - shaftH / 2, width: (x1 - headW) - x0, height: shaftH))
// Head.
ctx.beginPath()
ctx.move(to: CGPoint(x: x1, y: cy))
ctx.addLine(to: CGPoint(x: x1 - headW, y: cy + headH / 2))
ctx.addLine(to: CGPoint(x: x1 - headW, y: cy - headH / 2))
ctx.closePath()
ctx.fillPath()

// Text drawing via AppKit on top of the CG context.
NSGraphicsContext.current = NSGraphicsContext(cgContext: ctx, flipped: false)

func draw(_ s: String, font: NSFont, color: NSColor, centerY: CGFloat) {
    let para = NSMutableParagraphStyle()
    para.alignment = .center
    let attrs: [NSAttributedString.Key: Any] = [
        .font: font, .foregroundColor: color, .paragraphStyle: para,
    ]
    let str = NSAttributedString(string: s, attributes: attrs)
    let size = str.size()
    str.draw(in: CGRect(x: 0, y: centerY - size.height / 2, width: fw, height: size.height))
}

draw("Install GreywatchEE",
     font: .systemFont(ofSize: 26, weight: .semibold),
     color: NSColor(calibratedWhite: 0.97, alpha: 1),
     centerY: fh - 56)
draw("Drag the app onto the Applications folder",
     font: .systemFont(ofSize: 14, weight: .regular),
     color: NSColor(calibratedWhite: 0.62, alpha: 1),
     centerY: 56)

NSGraphicsContext.current = nil

guard let img = ctx.makeImage() else { fatalError("could not render image") }
let rep = NSBitmapImageRep(cgImage: img)
guard let png = rep.representation(using: .png, properties: [:]) else { fatalError("could not encode PNG") }
do {
    try png.write(to: URL(fileURLWithPath: outPath))
    FileHandle.standardError.write("wrote \(outPath) (\(W)x\(H))\n".data(using: .utf8)!)
} catch {
    fatalError("could not write \(outPath): \(error)")
}
