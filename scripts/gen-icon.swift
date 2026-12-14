#!/usr/bin/env swift

import AppKit
import CoreGraphics
import Foundation
import SwiftUI

guard CommandLine.arguments.count >= 2 else {
    fputs("usage: gen-icon.swift <output.icns> [preview-1024.png]\n", stderr)
    exit(1)
}

let outputPath = CommandLine.arguments[1]
let previewPNGPath: String? = CommandLine.arguments.count >= 3 ? CommandLine.arguments[2] : nil

struct IconSlot {
    let typeCode: String
    let pixelSize: Int
}

let slots: [IconSlot] = [
    IconSlot(typeCode: "icp4", pixelSize: 16),
    IconSlot(typeCode: "icp5", pixelSize: 32),
    IconSlot(typeCode: "icp6", pixelSize: 64),
    IconSlot(typeCode: "ic07", pixelSize: 128),
    IconSlot(typeCode: "ic08", pixelSize: 256),
    IconSlot(typeCode: "ic09", pixelSize: 512),
    IconSlot(typeCode: "ic10", pixelSize: 1024)
]

func srgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    return CGColor(colorSpace: cs, components: [r / 255.0, g / 255.0, b / 255.0, a])!
}

/// Builds a standard macOS continuous rounded-square (Apple HIG squircle) CGPath for `rect`.
func makeContinuousSquirclePath(in rect: CGRect, cornerRadius: CGFloat) -> CGPath {
    return RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        .path(in: rect)
        .cgPath
}

/// Resolves `.stitch/designs/app-icon.png` relative to this script or current working directory.
func findStitchAppIconURL() -> URL? {
    let fm = FileManager.default
    let scriptURL = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
    let repoRootFromScript = scriptURL.deletingLastPathComponent().deletingLastPathComponent()
    let candidates = [
        repoRootFromScript.appendingPathComponent(".stitch/designs/app-icon.png"),
        URL(fileURLWithPath: fm.currentDirectoryPath).appendingPathComponent(".stitch/designs/app-icon.png")
    ]
    for url in candidates {
        if fm.fileExists(atPath: url.path) {
            return url
        }
    }
    return nil
}

/// Loads `.stitch/designs/app-icon.png`, detects the non-background squircle tile bounds
/// (stripping canvas background and soft outer shadow halo), and returns a tightly cropped CGImage.
func loadCroppedStitchIcon(from url: URL) -> CGImage? {
    guard let nsImage = NSImage(contentsOf: url) else {
        return nil
    }
    var proposedRect = NSRect(origin: .zero, size: nsImage.size)
    guard let cgImage = nsImage.cgImage(forProposedRect: &proposedRect, context: nil, hints: nil) else {
        return nil
    }

    let w = cgImage.width
    let h = cgImage.height
    guard w >= 32, h >= 32 else { return nil }

    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    let bitmapInfo = CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue)
    var pixels = [UInt8](repeating: 0, count: w * h * 4)
    guard let ctx = CGContext(
        data: &pixels,
        width: w,
        height: h,
        bitsPerComponent: 8,
        bytesPerRow: w * 4,
        space: cs,
        bitmapInfo: bitmapInfo.rawValue
    ) else {
        return nil
    }
    ctx.draw(cgImage, in: CGRect(x: 0, y: 0, width: w, height: h))

    @inline(__always)
    func pixel(_ x: Int, _ y: Int) -> (r: Int, g: Int, b: Int, a: Int) {
        let i = (y * w + x) * 4
        return (Int(pixels[i]), Int(pixels[i + 1]), Int(pixels[i + 2]), Int(pixels[i + 3]))
    }

    // Average the 4 corner pixels to identify the solid canvas background color (e.g. #FAF7F2 / #FAF6F2).
    let corners = [pixel(0, 0), pixel(w - 1, 0), pixel(0, h - 1), pixel(w - 1, h - 1)]
    let bgR = corners.map(\.r).reduce(0, +) / 4
    let bgG = corners.map(\.g).reduce(0, +) / 4
    let bgB = corners.map(\.b).reduce(0, +) / 4
    let bgA = corners.map(\.a).reduce(0, +) / 4

    func diffFromBG(_ x: Int, _ y: Int) -> Int {
        let p = pixel(x, y)
        return abs(p.r - bgR) + abs(p.g - bgG) + abs(p.b - bgB) + abs(p.a - bgA)
    }

    // Step 1: Detect rough bounding box of pixels differing from canvas background.
    let bgThreshold = 10
    var minX = w
    var minY = h
    var maxX = -1
    var maxY = -1
    for y in 0..<h {
        for x in 0..<w {
            if diffFromBG(x, y) > bgThreshold {
                if x < minX { minX = x }
                if x > maxX { maxX = x }
                if y < minY { minY = y }
                if y > maxY { maxY = y }
            }
        }
    }

    guard minX < maxX, minY < maxY else {
        return cgImage
    }

    // Step 2: Refine each flat side of the squircle by scanning inward along the center 30% band
    // to find the crisp tile boundary edge (peak 1D color derivative), stripping any soft outer drop shadow.
    let roughW = maxX - minX + 1
    let roughH = maxY - minY + 1
    let searchDepthX = max(4, Int(Double(roughW) * 0.14))
    let searchDepthY = max(4, Int(Double(roughH) * 0.14))

    let bandY0 = minY + Int(Double(roughH) * 0.35)
    let bandY1 = minY + Int(Double(roughH) * 0.65)
    let bandX0 = minX + Int(Double(roughW) * 0.35)
    let bandX1 = minX + Int(Double(roughW) * 0.65)

    func avgHorizontalGrad(at x: Int) -> Double {
        guard x > 0, x + 1 < w, bandY1 >= bandY0 else { return 0 }
        var sum = 0
        for y in bandY0...bandY1 {
            let a = pixel(x - 1, y)
            let b = pixel(x + 1, y)
            sum += abs(a.r - b.r) + abs(a.g - b.g) + abs(a.b - b.b)
        }
        return Double(sum) / Double(bandY1 - bandY0 + 1)
    }

    func avgVerticalGrad(at y: Int) -> Double {
        guard y > 0, y + 1 < h, bandX1 >= bandX0 else { return 0 }
        var sum = 0
        for x in bandX0...bandX1 {
            let a = pixel(x, y - 1)
            let b = pixel(x, y + 1)
            sum += abs(a.r - b.r) + abs(a.g - b.g) + abs(a.b - b.b)
        }
        return Double(sum) / Double(bandX1 - bandX0 + 1)
    }

    func refineEdge(range: ClosedRange<Int>, grad: (Int) -> Double, fallback: Int, insetDir: Int) -> Int {
        var bestIdx = fallback
        var bestGrad = 0.0
        for i in range {
            let g = grad(i)
            if g > bestGrad {
                bestGrad = g
                bestIdx = i
            }
        }
        // Only apply edge refinement + 1px interior trim when a clear tile edge step is detected.
        guard bestGrad >= 12.0 else { return fallback }
        return bestIdx + insetDir
    }

    var cropLeft = refineEdge(
        range: minX...min(w - 2, minX + searchDepthX),
        grad: avgHorizontalGrad,
        fallback: minX,
        insetDir: 1
    )
    var cropRight = refineEdge(
        range: max(1, maxX - searchDepthX)...maxX,
        grad: avgHorizontalGrad,
        fallback: maxX,
        insetDir: -1
    )
    var cropTop = refineEdge(
        range: minY...min(h - 2, minY + searchDepthY),
        grad: avgVerticalGrad,
        fallback: minY,
        insetDir: 1
    )
    var cropBottom = refineEdge(
        range: max(1, maxY - searchDepthY)...maxY,
        grad: avgVerticalGrad,
        fallback: maxY,
        insetDir: -1
    )

    // Keep crop square by centering onto the smaller dimension if off by a few pixels.
    let cw = cropRight - cropLeft + 1
    let ch = cropBottom - cropTop + 1
    if cw > 16 && ch > 16 {
        let side = min(cw, ch)
        let cx = Double(cropLeft + cropRight) * 0.5
        let cy = Double(cropTop + cropBottom) * 0.5
        cropLeft = max(0, Int(round(cx - Double(side - 1) * 0.5)))
        cropTop = max(0, Int(round(cy - Double(side - 1) * 0.5)))
        cropRight = min(w - 1, cropLeft + side - 1)
        cropBottom = min(h - 1, cropTop + side - 1)
    }

    let cropRect = CGRect(
        x: cropLeft,
        y: cropTop,
        width: max(1, cropRight - cropLeft + 1),
        height: max(1, cropBottom - cropTop + 1)
    )
    print("Loaded Stitch icon \(url.lastPathComponent) (\(w)x\(h)) -> cropped squircle rect \(Int(cropRect.minX)),\(Int(cropRect.minY)) \(Int(cropRect.width))x\(Int(cropRect.height))")
    return cgImage.cropping(to: cropRect) ?? cgImage
}

/// Renders an icon slot PNG from the cropped Stitch artwork clipped inside an Apple HIG
/// continuous macOS squircle (~10% transparent padding on 1024x1024 canvas).
func renderStitchIconPNG(artwork: CGImage, size: Int) -> Data {
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    let bitmapInfo = CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue)
    guard let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: cs,
        bitmapInfo: bitmapInfo.rawValue
    ) else {
        fatalError("Failed to create CGContext for size \(size)")
    }

    ctx.interpolationQuality = .high
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let s = CGFloat(size)
    ctx.clear(CGRect(x: 0, y: 0, width: s, height: s))

    // Standard Apple HIG macOS icon tile geometry (824x824 inside 1024x1024 -> ~9.77% transparent padding)
    let pad = s * 0.09765625
    let box = CGRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
    let cornerRadius = box.width * 0.2237
    let squirclePath = makeContinuousSquirclePath(in: box, cornerRadius: cornerRadius)

    // 1. Subtle native macOS drop shadow (for sizes >= 64px)
    if size >= 64 {
        ctx.saveGState()
        ctx.setShadow(
            offset: CGSize(width: 0, height: -max(1.0, s * 0.014)),
            blur: max(2.0, s * 0.028),
            color: srgb(43, 33, 26, 0.18)
        )
        ctx.setFillColor(srgb(255, 253, 249, 1.0))
        ctx.addPath(squirclePath)
        ctx.fillPath()
        ctx.restoreGState()
    }

    // 2. Clipped Stitch artwork inside the continuous macOS squircle
    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.clip()
    ctx.draw(artwork, in: box)
    ctx.restoreGState()

    // 3. Crisp hairline border for definition on light wallpapers & Dock
    ctx.saveGState()
    let borderWidth = max(0.75, s / 512.0)
    let borderBox = box.insetBy(dx: borderWidth * 0.5, dy: borderWidth * 0.5)
    let borderRadius = max(0, cornerRadius - borderWidth * 0.5)
    let borderPath = makeContinuousSquirclePath(in: borderBox, cornerRadius: borderRadius)
    ctx.addPath(borderPath)
    ctx.setStrokeColor(srgb(120, 90, 60, 0.14))
    ctx.setLineWidth(borderWidth)
    ctx.strokePath()
    ctx.restoreGState()

    guard let cgImage = ctx.makeImage() else {
        fatalError("Failed to create CGImage for size \(size)")
    }
    let rep = NSBitmapImageRep(cgImage: cgImage)
    rep.size = NSSize(width: size, height: size)
    guard let pngData = rep.representation(using: .png, properties: [:]) else {
        fatalError("Failed to encode PNG for size \(size)")
    }
    return pngData
}

/// Builds a smooth, modern, minimal geometric shield centered in `rect` (CoreGraphics bottom-left origin).
func makeMinimalShieldPath(in rect: CGRect) -> CGPath {
    let x = rect.minX
    let y = rect.minY
    let w = rect.width
    let h = rect.height
    let cx = rect.midX

    // Coordinates in normalized [0..1] where y=1 is top, y=0 is bottom
    func pt(_ nx: CGFloat, _ ny: CGFloat) -> CGPoint {
        CGPoint(x: x + nx * w, y: y + ny * h)
    }

    let path = CGMutablePath()

    // Start at top-center crisp architectural crest
    path.move(to: CGPoint(x: cx, y: y + h * 1.00))

    // Top-right taut sloped shoulder -> softly rounded upper-right corner
    path.addCurve(
        to: pt(0.950, 0.875),
        control1: pt(0.66, 0.980),
        control2: pt(0.84, 0.915)
    )
    path.addCurve(
        to: pt(1.00, 0.780),
        control1: pt(0.988, 0.855),
        control2: pt(1.00, 0.822)
    )

    // Right flank smoothly tapering down to rounded bottom apex
    path.addCurve(
        to: pt(0.920, 0.380),
        control1: pt(1.00, 0.610),
        control2: pt(0.975, 0.480)
    )
    path.addCurve(
        to: pt(0.552, 0.024),
        control1: pt(0.848, 0.228),
        control2: pt(0.695, 0.092)
    )

    // Smooth rounded bottom apex
    path.addCurve(
        to: pt(0.448, 0.024),
        control1: pt(0.518, 0.002),
        control2: pt(0.482, 0.002)
    )

    // Left flank mirroring right flank upward
    path.addCurve(
        to: pt(0.080, 0.380),
        control1: pt(0.305, 0.092),
        control2: pt(0.152, 0.228)
    )
    path.addCurve(
        to: pt(0.00, 0.780),
        control1: pt(0.025, 0.480),
        control2: pt(0.00, 0.610)
    )
    path.addCurve(
        to: pt(0.050, 0.875),
        control1: pt(0.00, 0.822),
        control2: pt(0.012, 0.855)
    )
    path.addCurve(
        to: CGPoint(x: cx, y: y + h * 1.00),
        control1: pt(0.16, 0.915),
        control2: pt(0.34, 0.980)
    )

    path.closeSubpath()
    return path
}

/// Procedural fallback renderer matching RiskControl's warm terracotta & ivory design system.
/// Used only when `.stitch/designs/app-icon.png` is absent.
func renderProceduralIconPNG(size: Int) -> Data {
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    let bitmapInfo = CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue)
    guard let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: cs,
        bitmapInfo: bitmapInfo.rawValue
    ) else {
        fatalError("Failed to create CGContext for size \(size)")
    }

    ctx.interpolationQuality = .high
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let s = CGFloat(size)
    ctx.clear(CGRect(x: 0, y: 0, width: s, height: s))

    // Standard Apple HIG macOS icon tile geometry (824x824 inside 1024x1024)
    let pad = s * 0.09765625
    let box = CGRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
    let cornerRadius = box.width * 0.2237
    let squirclePath = makeContinuousSquirclePath(in: box, cornerRadius: cornerRadius)

    // 1. Subtle native macOS drop shadow (for sizes >= 64px)
    if size >= 64 {
        ctx.saveGState()
        ctx.setShadow(
            offset: CGSize(width: 0, height: -max(1.0, s * 0.014)),
            blur: max(2.0, s * 0.028),
            color: srgb(43, 33, 26, 0.18)
        )
        ctx.setFillColor(srgb(255, 253, 249, 1.0))
        ctx.addPath(squirclePath)
        ctx.fillPath()
        ctx.restoreGState()
    }

    // 2. Clean matte Warm Ivory tile (#FFFDF9 -> #F3ECE2)
    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.clip()

    let tileColors = [srgb(255, 253, 249, 1.0), srgb(243, 236, 226, 1.0)] as CFArray
    let tileLocations: [CGFloat] = [0.0, 1.0]
    if let tileGradient = CGGradient(colorsSpace: cs, colors: tileColors, locations: tileLocations) {
        ctx.drawLinearGradient(
            tileGradient,
            start: CGPoint(x: box.midX, y: box.maxY),
            end: CGPoint(x: box.midX, y: box.minY),
            options: []
        )
    }
    ctx.restoreGState()

    // 3. Crisp hairline tile border for definition on light wallpapers
    ctx.saveGState()
    let borderWidth = max(0.75, s / 512.0)
    let borderBox = box.insetBy(dx: borderWidth * 0.5, dy: borderWidth * 0.5)
    let borderRadius = max(0, cornerRadius - borderWidth * 0.5)
    let borderPath = makeContinuousSquirclePath(in: borderBox, cornerRadius: borderRadius)
    ctx.addPath(borderPath)
    ctx.setStrokeColor(srgb(120, 90, 60, 0.14))
    ctx.setLineWidth(borderWidth)
    ctx.strokePath()
    ctx.restoreGState()

    // 4. Central Minimal Terracotta Shield (confident balanced proportions: ~49% width, ~56% height of tile)
    let shieldW = box.width * 0.49
    let shieldH = box.height * 0.56
    let shieldRect = CGRect(
        x: box.midX - shieldW * 0.5,
        y: box.midY - shieldH * 0.5 - box.height * 0.006, // optical vertical centering
        width: shieldW,
        height: shieldH
    )
    let shieldPath = makeMinimalShieldPath(in: shieldRect)

    ctx.saveGState()
    ctx.addPath(shieldPath)
    ctx.clip()

    // Subtle matte Terracotta Amber gradient (#D26137 -> #BC4F28)
    let shieldColors = [srgb(210, 97, 55, 1.0), srgb(188, 79, 40, 1.0)] as CFArray
    let shieldLocations: [CGFloat] = [0.0, 1.0]
    if let shieldGradient = CGGradient(colorsSpace: cs, colors: shieldColors, locations: shieldLocations) {
        ctx.drawLinearGradient(
            shieldGradient,
            start: CGPoint(x: shieldRect.midX, y: shieldRect.maxY),
            end: CGPoint(x: shieldRect.midX, y: shieldRect.minY),
            options: []
        )
    }
    ctx.restoreGState()

    // 5. Crisp Minimal Warm-Ivory Checkmark inside the shield
    ctx.saveGState()
    let checkPath = CGMutablePath()
    let p1 = CGPoint(
        x: shieldRect.minX + shieldRect.width * 0.300,
        y: shieldRect.minY + shieldRect.height * 0.525
    )
    let p2 = CGPoint(
        x: shieldRect.minX + shieldRect.width * 0.448,
        y: shieldRect.minY + shieldRect.height * 0.388
    )
    let p3 = CGPoint(
        x: shieldRect.minX + shieldRect.width * 0.712,
        y: shieldRect.minY + shieldRect.height * 0.652
    )
    checkPath.move(to: p1)
    checkPath.addLine(to: p2)
    checkPath.addLine(to: p3)

    ctx.addPath(checkPath)
    ctx.setStrokeColor(srgb(255, 253, 249, 1.0))
    ctx.setLineWidth(max(1.5, shieldRect.width * 0.098))
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.strokePath()
    ctx.restoreGState()

    guard let cgImage = ctx.makeImage() else {
        fatalError("Failed to create CGImage for size \(size)")
    }
    let rep = NSBitmapImageRep(cgImage: cgImage)
    rep.size = NSSize(width: size, height: size)
    guard let pngData = rep.representation(using: .png, properties: [:]) else {
        fatalError("Failed to encode PNG for size \(size)")
    }
    return pngData
}

func appendUInt32BE(_ data: inout Data, _ value: UInt32) {
    var be = value.bigEndian
    withUnsafeBytes(of: &be) { bytes in
        data.append(contentsOf: bytes)
    }
}

let stitchArtwork: CGImage? = findStitchAppIconURL().flatMap(loadCroppedStitchIcon(from:))
if stitchArtwork == nil {
    print("Stitch app-icon.png not found; using procedural fallback renderer")
}

var chunksData = Data()
var preview1024Data: Data?

for slot in slots {
    let png: Data
    if let artwork = stitchArtwork {
        png = renderStitchIconPNG(artwork: artwork, size: slot.pixelSize)
    } else {
        png = renderProceduralIconPNG(size: slot.pixelSize)
    }
    if slot.pixelSize == 1024 {
        preview1024Data = png
    }
    let typeData = slot.typeCode.data(using: .ascii)!
    precondition(typeData.count == 4)
    chunksData.append(typeData)
    appendUInt32BE(&chunksData, UInt32(8 + png.count))
    chunksData.append(png)
}

var icnsData = Data("icns".data(using: .ascii)!)
appendUInt32BE(&icnsData, UInt32(8 + chunksData.count))
icnsData.append(chunksData)

let outURL = URL(fileURLWithPath: outputPath)
try FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
try icnsData.write(to: outURL, options: .atomic)
print("Generated \(outputPath) (\(icnsData.count) bytes)")

if let previewPath = previewPNGPath, let png1024 = preview1024Data {
    let previewURL = URL(fileURLWithPath: previewPath)
    try FileManager.default.createDirectory(at: previewURL.deletingLastPathComponent(), withIntermediateDirectories: true)
    try png1024.write(to: previewURL, options: .atomic)
    print("Generated preview PNG: \(previewPath) (\(png1024.count) bytes)")
}
