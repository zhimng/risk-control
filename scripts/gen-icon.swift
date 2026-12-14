#!/usr/bin/env swift

import AppKit
import CoreGraphics
import Foundation
import ImageIO

guard CommandLine.arguments.count >= 2 else {
    fputs("usage: gen-icon.swift <output.icns>\n", stderr)
    exit(1)
}

let outputPath = CommandLine.arguments[1]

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

func resolveSourceIconURL() -> URL {
    let fm = FileManager.default
    var candidates: [URL] = []

    let arg0URL = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
    candidates.append(
        arg0URL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent(".stitch/designs/app-icon.png")
    )

    let fileURL = URL(fileURLWithPath: #filePath).standardizedFileURL
    candidates.append(
        fileURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent(".stitch/designs/app-icon.png")
    )

    let cwdURL = URL(fileURLWithPath: fm.currentDirectoryPath, isDirectory: true)
    candidates.append(cwdURL.appendingPathComponent(".stitch/designs/app-icon.png"))

    for url in candidates {
        if fm.fileExists(atPath: url.path) {
            return url
        }
    }

    let searched = candidates.map(\.path).joined(separator: ", ")
    fputs("error: could not find Stitch app-icon.png. Searched: \(searched)\n", stderr)
    exit(1)
}

func loadCroppedSourceCGImage() -> CGImage {
    let sourceURL = resolveSourceIconURL()
    guard let imageSource = CGImageSourceCreateWithURL(sourceURL as CFURL, nil),
          let fullImage = CGImageSourceCreateImageAtIndex(imageSource, 0, nil) else {
        fputs("error: failed to load CGImage from \(sourceURL.path)\n", stderr)
        exit(1)
    }

    let w = CGFloat(fullImage.width)
    let h = CGFloat(fullImage.height)
    let cropRect = CGRect(
        x: w * 0.21875,
        y: h * 0.21875,
        width: w * 0.5625,
        height: h * 0.5625
    ).integral

    guard let cropped = fullImage.cropping(to: cropRect) else {
        fputs("error: failed to crop squircle region \(cropRect) from \(sourceURL.path)\n", stderr)
        exit(1)
    }
    return cropped
}

let croppedIconImage = loadCroppedSourceCGImage()

func renderIconPNG(size: Int, sourceImage: CGImage) -> Data {
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bitmapInfo = CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue)
    guard let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: bitmapInfo.rawValue
    ) else {
        fatalError("Failed to create CGContext for size \(size)")
    }

    ctx.interpolationQuality = .high
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let s = CGFloat(size)
    ctx.clear(CGRect(x: 0, y: 0, width: s, height: s))

    let pad = s * 0.0976
    let box = CGRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
    let cornerRadius = box.width * 0.228
    let squirclePath = CGPath(roundedRect: box, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

    // Subtle warm drop shadow outside the clipped squircle for slots >= 64px
    if size >= 64 {
        ctx.saveGState()
        let shadowColor = CGColor(colorSpace: colorSpace, components: [0.24, 0.14, 0.08, 0.26])!
        ctx.setShadow(
            offset: CGSize(width: 0, height: -max(1.0, s * 0.018)),
            blur: max(2.0, s * 0.036),
            color: shadowColor
        )
        ctx.setFillColor(CGColor(colorSpace: colorSpace, components: [0.78, 0.35, 0.20, 1.0])!)
        ctx.addPath(squirclePath)
        ctx.fillPath()
        ctx.restoreGState()
    }

    // Draw cropped Stitch icon inside continuous rounded squircle clip
    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.clip()
    ctx.draw(sourceImage, in: box)
    ctx.restoreGState()

    // Crisp subtle inner rim highlight
    ctx.saveGState()
    let rimWidth = max(0.5, min(1.0, s / 512.0))
    let rimBox = box.insetBy(dx: rimWidth * 0.5, dy: rimWidth * 0.5)
    let rimRadius = max(0, cornerRadius - rimWidth * 0.5)
    let rimPath = CGPath(roundedRect: rimBox, cornerWidth: rimRadius, cornerHeight: rimRadius, transform: nil)
    ctx.addPath(rimPath)
    ctx.setStrokeColor(CGColor(colorSpace: colorSpace, components: [1.0, 0.96, 0.91, 0.24])!)
    ctx.setLineWidth(rimWidth)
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

var chunksData = Data()
for slot in slots {
    let png = renderIconPNG(size: slot.pixelSize, sourceImage: croppedIconImage)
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
