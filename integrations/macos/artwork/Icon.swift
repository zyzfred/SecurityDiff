// Generate every iconset scale from the same Security Diff shield outline.
import Foundation
import CoreGraphics
import ImageIO

let output = URL(fileURLWithPath: CommandLine.arguments[1])
let destination = CGImageDestinationCreateWithURL(output as CFURL, "com.apple.icns" as CFString, 10, nil)!
let space = CGColorSpace(name: CGColorSpace.sRGB)!
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let n = size * scale
        let ratio = CGFloat(n) / 1024
        let draw = CGContext(data: nil, width: n, height: n, bitsPerComponent: 8, bytesPerRow: 0,
                             space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        draw.scaleBy(x: ratio, y: ratio)
        let base = CGPath(roundedRect: CGRect(x: 100, y: 100, width: 824, height: 824),
                          cornerWidth: 186, cornerHeight: 186, transform: nil)
        draw.saveGState()
        draw.setShadow(offset: CGSize(width: 0, height: -16 * ratio), blur: 24 * ratio,
                       color: CGColor(gray: 0, alpha: 0.25))
        draw.addPath(base)
        draw.fillPath()
        draw.restoreGState()
        draw.addPath(base)
        draw.clip()
        let colors = [CGColor(red: 0.14, green: 0.59, blue: 0.47, alpha: 1),
                      CGColor(red: 0.055, green: 0.36, blue: 0.30, alpha: 1),
                      CGColor(red: 0.02, green: 0.23, blue: 0.20, alpha: 1)]
        let gradient = CGGradient(colorsSpace: space, colors: colors as CFArray, locations: [0, 0.56, 1])!
        draw.drawLinearGradient(gradient, start: CGPoint(x: 260, y: 924), end: CGPoint(x: 764, y: 100),
                                options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
        draw.setLineWidth(9)
        draw.setStrokeColor(CGColor(gray: 1, alpha: 0.18))
        draw.addPath(base)
        draw.strokePath()
        let shield = CGMutablePath()
        shield.move(to: CGPoint(x: 512, y: 822))
        shield.addLine(to: CGPoint(x: 768, y: 724))
        shield.addLine(to: CGPoint(x: 768, y: 520))
        shield.addCurve(to: CGPoint(x: 512, y: 222),
                        control1: CGPoint(x: 768, y: 390), control2: CGPoint(x: 669, y: 301))
        shield.addCurve(to: CGPoint(x: 256, y: 520),
                        control1: CGPoint(x: 355, y: 301), control2: CGPoint(x: 256, y: 390))
        shield.addLine(to: CGPoint(x: 256, y: 724))
        shield.closeSubpath()
        draw.setFillColor(CGColor(red: 0.96, green: 1, blue: 0.98, alpha: 1))
        draw.addPath(shield)
        draw.fillPath()
        draw.setLineCap(.round)
        draw.setLineWidth(size < 32 ? 61 : 51)
        draw.setStrokeColor(colors[1])
        draw.strokeLineSegments(between: [CGPoint(x: 375, y: 625), CGPoint(x: 518, y: 625),
                                          CGPoint(x: 515, y: 464), CGPoint(x: 653, y: 464),
                                          CGPoint(x: 584, y: 395), CGPoint(x: 584, y: 533)])
        let density = [kCGImagePropertyDPIWidth: 72 * scale, kCGImagePropertyDPIHeight: 72 * scale]
        CGImageDestinationAddImage(destination, draw.makeImage()!, density as CFDictionary)
    }
}
guard CGImageDestinationFinalize(destination) else { exit(1) }
