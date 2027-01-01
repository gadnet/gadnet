package disk

import "testing"

const listPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AllDisks</key>
	<array><string>disk4</string><string>disk4s1</string><string>disk4s2</string></array>
	<key>AllDisksAndPartitions</key>
	<array>
		<dict>
			<key>DeviceIdentifier</key><string>disk4</string>
			<key>Partitions</key>
			<array>
				<dict><key>DeviceIdentifier</key><string>disk4s1</string><key>MountPoint</key><string>/Volumes/BOOT</string><key>Size</key><integer>4294967296</integer></dict>
				<dict><key>DeviceIdentifier</key><string>disk4s2</string><key>Size</key><integer>27000000000</integer></dict>
			</array>
			<key>Size</key><integer>31914983424</integer>
		</dict>
	</array>
	<key>WholeDisks</key>
	<array><string>disk4</string></array>
	<key>Removable</key><true/>
	<key>Internal</key><false/>
</dict>
</plist>`

func TestParsePlist(t *testing.T) {
	d, err := parsePlist([]byte(listPlist))
	if err != nil {
		t.Fatal(err)
	}
	if w := d.array("WholeDisks"); len(w) != 1 || w[0] != "disk4" {
		t.Fatalf("WholeDisks %v", w)
	}
	if !d.bool("Removable") || d.bool("Internal") {
		t.Fatal("booleans")
	}
	parts := d.array("AllDisksAndPartitions")[0].(plistDict).array("Partitions")
	if parts[0].(plistDict).str("MountPoint") != "/Volumes/BOOT" || parts[1].(plistDict).int("Size") != 27000000000 {
		t.Fatalf("%v", parts)
	}
}
