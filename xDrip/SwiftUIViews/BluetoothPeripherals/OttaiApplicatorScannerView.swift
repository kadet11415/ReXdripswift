//
//  OttaiApplicatorScannerView.swift
//  xDrip
//
//  WS-6 (в): full-screen QR scanner for the Ottai applicator code.
//
//  AVFoundation-based so it works from the deployment target (16.2); the donor
//  variant (SyaiKitUI SyaiApplicatorScannerView, MIT, Nightscout Foundation)
//  uses VisionKit DataScannerViewController, which requires iOS 18. QR
//  semantics: the payload carries the sensor MAC as plain text, normalized by
//  the vendored SyaiApplicatorCode.
//

import AVFoundation
import SwiftUI

struct OttaiApplicatorScannerView: View {
    var onScan: (String) -> Void
    var onCancel: () -> Void
    @State private var cameraError: String?

    var body: some View {
        ZStack(alignment: .bottom) {
            Color.black.ignoresSafeArea()
            OttaiApplicatorCameraPreview(onScan: onScan, onError: { message in
                cameraError = message
            })
            .ignoresSafeArea()
            VStack(spacing: 16) {
                Text(cameraError ?? Texts_BluetoothPeripheralsView.applicatorScannerTitle)
                    .font(.callout)
                    .foregroundStyle(.white)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
                Button(Texts_Common.Cancel) { onCancel() }
                    .buttonStyle(.borderedProminent)
                    .padding(.bottom, 24)
            }
            .padding()
        }
    }
}

// MARK: - camera

private final class OttaiApplicatorPreviewUIView: UIView {
    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
    var previewLayer: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
}

private struct OttaiApplicatorCameraPreview: UIViewRepresentable {
    var onScan: (String) -> Void
    var onError: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onScan: onScan, onError: onError)
    }

    func makeUIView(context: Context) -> OttaiApplicatorPreviewUIView {
        let view = OttaiApplicatorPreviewUIView()
        context.coordinator.previewLayer = view.previewLayer
        context.coordinator.start()
        return view
    }

    func updateUIView(_ uiView: OttaiApplicatorPreviewUIView, context: Context) {}

    static func dismantleUIView(_ uiView: OttaiApplicatorPreviewUIView, coordinator: Coordinator) {
        coordinator.stop()
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        private let onScan: (String) -> Void
        private let onError: (String) -> Void
        private let session = AVCaptureSession()
        private let sessionQueue = DispatchQueue(label: "OttaiApplicatorScanner.session")
        weak var previewLayer: AVCaptureVideoPreviewLayer?
        private var delivered = false
        private var permissionRequested = false

        init(onScan: @escaping (String) -> Void, onError: @escaping (String) -> Void) {
            self.onScan = onScan
            self.onError = onError
        }

        func start() {
            sessionQueue.async { [weak self] in
                self?.configureAndStart()
            }
        }

        func stop() {
            sessionQueue.async { [weak self] in
                guard let self, self.session.isRunning else { return }
                self.session.stopRunning()
            }
        }

        private func reportError() {
            DispatchQueue.main.async { [weak self] in
                self?.onError(Texts_BluetoothPeripheralsView.applicatorCameraUnavailable)
            }
        }

        private func configureAndStart() {
            guard !delivered else { return }
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized:
                break
            case .notDetermined:
                guard !permissionRequested else {
                    reportError()
                    return
                }
                permissionRequested = true
                AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                    guard let self else { return }
                    if granted {
                        self.sessionQueue.async { self.configureAndStart() }
                    } else {
                        self.reportError()
                    }
                }
                return
            default:
                reportError()
                return
            }

            guard let camera = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: camera),
                  session.canAddInput(input) else {
                reportError()
                return
            }
            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else {
                reportError()
                return
            }

            session.beginConfiguration()
            session.addInput(input)
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            guard output.availableMetadataObjectTypes.contains(.qr) else {
                session.commitConfiguration()
                reportError()
                return
            }
            output.metadataObjectTypes = [.qr]
            session.commitConfiguration()

            previewLayer?.session = session
            previewLayer?.videoGravity = .resizeAspectFill
            if !session.isRunning {
                session.startRunning()
            }
        }

        func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard !delivered else { return }
            for object in metadataObjects {
                guard let code = object as? AVMetadataMachineReadableCodeObject,
                      code.type == .qr,
                      let payload = code.stringValue,
                      let mac = SyaiApplicatorCode.mac(fromPayload: payload) else {
                    // Other QR codes in view are ignored: keep scanning until a
                    // MAC-shaped payload arrives (donor semantics).
                    continue
                }
                delivered = true
                UISelectionFeedbackGenerator().selectionChanged()
                stop()
                onScan(mac)
                return
            }
        }
    }
}
