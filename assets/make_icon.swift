import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count > 1 else { exit(1) }
let outPath = CommandLine.arguments[1]
let size: CGFloat = 1024

let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil,
    pixelsWide: Int(size),
    pixelsHigh: Int(size),
    bitsPerSample: 8,
    samplesPerPixel: 4,
    hasAlpha: true,
    isPlanar: false,
    colorSpaceName: .deviceRGB,
    bytesPerRow: 0,
    bitsPerPixel: 0
)!

NSGraphicsContext.saveGraphicsState()
let ctx = NSGraphicsContext(bitmapImageRep: rep)!
NSGraphicsContext.current = ctx
let cg = ctx.cgContext

// Rounded macOS icon background (squircle-like)
let inset: CGFloat = 64
let rect = CGRect(x: inset, y: inset, width: size - inset * 2, height: size - inset * 2)
let bgPath = NSBezierPath(roundedRect: rect, xRadius: 205, yRadius: 205)
bgPath.addClip()

let colors = [
    NSColor(red: 0.08, green: 0.36, blue: 0.86, alpha: 1.0).cgColor,
    NSColor(red: 0.05, green: 0.68, blue: 0.68, alpha: 1.0).cgColor,
] as CFArray
let grad = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: colors, locations: [0.0, 1.0])!
cg.drawLinearGradient(grad, start: CGPoint(x: inset, y: size - inset), end: CGPoint(x: size - inset, y: inset), options: [])

// Subtle top highlight
NSColor.white.withAlphaComponent(0.12).setFill()
NSBezierPath(ovalIn: CGRect(x: 100, y: 540, width: 824, height: 500)).fill()

// USB connector metal top
NSColor(white: 0.92, alpha: 0.96).setFill()
let plugRect = CGRect(x: 392, y: 690, width: 240, height: 148)
NSBezierPath(roundedRect: plugRect, xRadius: 24, yRadius: 24).fill()

// USB plug holes
NSColor(red: 0.08, green: 0.44, blue: 0.78, alpha: 0.85).setFill()
NSBezierPath(roundedRect: CGRect(x: 438, y: 742, width: 48, height: 48), xRadius: 10, yRadius: 10).fill()
NSBezierPath(roundedRect: CGRect(x: 538, y: 742, width: 48, height: 48), xRadius: 10, yRadius: 10).fill()

// USB body
NSColor.white.setFill()
let bodyRect = CGRect(x: 312, y: 210, width: 400, height: 505)
NSBezierPath(roundedRect: bodyRect, xRadius: 68, yRadius: 68).fill()

// Shield emblem inside USB body
let shieldPath = NSBezierPath()
shieldPath.move(to: CGPoint(x: 512, y: 585))
shieldPath.line(to: CGPoint(x: 620, y: 540))
shieldPath.line(to: CGPoint(x: 620, y: 445))
shieldPath.curve(to: CGPoint(x: 512, y: 318), controlPoint1: CGPoint(x: 620, y: 382), controlPoint2: CGPoint(x: 565, y: 342))
shieldPath.curve(to: CGPoint(x: 404, y: 445), controlPoint1: CGPoint(x: 459, y: 342), controlPoint2: CGPoint(x: 404, y: 382))
shieldPath.line(to: CGPoint(x: 404, y: 540))
shieldPath.close()
NSColor(red: 0.07, green: 0.52, blue: 0.74, alpha: 1.0).setFill()
shieldPath.fill()

// Checkmark inside shield
let check = NSBezierPath()
check.move(to: CGPoint(x: 462, y: 454))
check.line(to: CGPoint(x: 498, y: 416))
check.line(to: CGPoint(x: 568, y: 492))
check.lineWidth = 24
check.lineCapStyle = .round
check.lineJoinStyle = .round
NSColor.white.setStroke()
check.stroke()

NSGraphicsContext.restoreGraphicsState()

let png = rep.representation(using: .png, properties: [:])!
try png.write(to: URL(fileURLWithPath: outPath))
