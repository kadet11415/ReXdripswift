import CoreData
import Foundation

// Sibionics GS3 CN sensor. Kept as a distinct entity from SibionicsCN (GS1) so the two sensor
// families can coexist and each keeps its own resume/identity state. The protocol identity (MAC)
// is read from the sensor at connect time, so declaredMAC/sensorCode are optional hints only.
@objc(SibionicsGS3CN)
public final class SibionicsGS3CN: NSManagedObject, BluetoothPeripheral {
    @NSManaged public var blePeripheral: BLEPeripheral
    @NSManaged public var sensorCode: String?
    @NSManaged public var declaredMAC: String?
    @NSManaged public var startAuthorized: Bool
    init(address: String, name: String, alias: String?, nsManagedObjectContext: NSManagedObjectContext) {
        super.init(entity: NSEntityDescription.entity(forEntityName: "SibionicsGS3CN", in: nsManagedObjectContext)!, insertInto: nsManagedObjectContext)
        blePeripheral = BLEPeripheral(address: address, name: name, alias: alias, bluetoothPeripheralType: .SibionicsGS3CNType, nsManagedObjectContext: nsManagedObjectContext)
        blePeripheral.shouldconnect = false
        blePeripheral.webOOPEnabled = true
    }
    private override init(entity: NSEntityDescription, insertInto context: NSManagedObjectContext?) { super.init(entity: entity, insertInto: context) }
    func bluetoothPeripheralType() -> BluetoothPeripheralType { .SibionicsGS3CNType }
    func getAddress() -> String { blePeripheral.address }
    func getDeviceName() -> String? { blePeripheral.name }
}