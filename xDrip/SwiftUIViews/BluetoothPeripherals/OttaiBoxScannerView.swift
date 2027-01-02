//
//  OttaiBoxScannerView.swift
//  xDrip
//
//  Camera scanner for the codes on an Ottai sensor box. Reads every visible
//  barcode, collapses duplicate serials, and only fills the Cloud ID field
//  after the user confirms the detected sensor ID. AVFoundation-based so it
//  works from the deployment target (16.2); manual entry stays available.
//

import AVFoundation
import SwiftUI

struct OttaiBoxScannerView: View {
    var onConfirm: (String) -> Void
    var onCancel: () -> Void
    @State private var scan = OttaiBoxScan.searching
    @State private var cameraError: String?

    var body: some View {
        NavigationStack {
            ZStack(alignment: .bottom) {
                Color.black.ignoresSafeArea()
                OttaiBoxCameraPreview(scan: $scan, onError: { message in
                    cameraError = message
                })
                .ignoresSafeArea()
                VStack(spacing: 16) {
                    scanResult
                    Button(Texts_Common.Cancel) { onCancel() }
                        .buttonStyle(.bordered)
                        .padding(.bottom, 24)
                }
                .padding()
            }
            .navigationTitle(Texts_BluetoothPeripheralsView.scanSensorBox)
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    @ViewBuilder private var scanResult: some View {
        if let cameraError {
            Text(cameraError)
                .font(.callout)
                .foregroundStyle(.white)
                .multilineTextAlignment(.center)
        } else {
            switch scan {
            case .searching:
                Text(Texts_BluetoothPeripheralsView.boxScannerTitle)
                    .font(.callout)
                    .foregroundStyle(.white)
                    .multilineTextAlignment(.center)
            case .unrecognized:
                Text(Texts_BluetoothPeripheralsView.boxScannerUnrecognized)
                    .font(.callout)
                    .foregroundStyle(.white)
                    .multilineTextAlignment(.center)
            case .multiple:
                Text(Texts_BluetoothPeripheralsView.boxScannerMultiple)
                    .font(.callout)
                    .foregroundStyle(.white)
                    .multilineTextAlignment(.center)
            case let .sensor(id):
                Button {
                    onConfirm(id)
                } label: {
                    VStack(spacing: 4) {
                        Text(Texts_BluetoothPeripheralsView.boxScannerUse)
                        Text(verbatim: id)
                            .monospaced()
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
            }
        }
    }
}

// MARK: - camera

private final class OttaiBoxPreviewUIView: UIView {
    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
    var previewLayer: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
}

private struct OttaiBoxCameraPreview: UIViewRepresentable {
    @Binding var scan: OttaiBoxScan
    var onError: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(scan: $scan, onError: onError)
    }

    func makeUIView(context: Context) -> OttaiBoxPreviewUIView {
        let view = OttaiBoxPreviewUIView()
        context.coordinator.previewLayer = view.previewLayer
        context.coordinator.start()
        return view
    }

    func updateUIView(_ uiView: OttaiBoxPreviewUIView, context: Context) {}

    static func dismantleUIView(_ uiView: OttaiBoxPreviewUIView, coordinator: Coordinator) {
        coordinator.stop()
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        private let scan: Binding<OttaiBoxScan>
        private let onError: (String) -> Void
        private let session = AVCaptureSession()
        private let sessionQueue = DispatchQueue(label: "OttaiBoxScanner.session")
        weak var previewLayer: AVCaptureVideoPreviewLayer?
        private var permissionRequested = false
        private var finished = false
        private static let wantedTypes: [AVMetadataObject.ObjectType] = [
            .qr, .dataMatrix, .code128, .pdf417, .aztec, .ean13
        ]

        init(scan: Binding<OttaiBoxScan>, onError: @escaping (String) -> Void) {
            self.scan = scan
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
            guard !finished else { return }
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
            let types = Self.wantedTypes.filter { output.availableMetadataObjectTypes.contains($0) }
            guard !types.isEmpty else {
                session.commitConfiguration()
                reportError()
                return
            }
            output.metadataObjectTypes = types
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
            guard !finished else { return }
            let labels = metadataObjects.compactMap {
                ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue
            }
            let result = OttaiBoxScan(labels: labels)
            guard result != scan.wrappedValue else { return }
            if case .sensor = result {
                UISelectionFeedbackGenerator().selectionChanged()
                finished = true
                stop()
            }
            scan.wrappedValue = result
        }
    }
}
