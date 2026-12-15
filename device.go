package main

import (
	"fmt"
	"time"

	"github.com/peskycipher/apk-dl/internal/gplay"
	"google.golang.org/protobuf/proto"
)

// singleAPKVersionCode is the highest Play Store client version that predates
// split delivery. Presenting it makes Play synthesize one monolithic,
// universal APK instead of base + split_config.*.apk pieces.
const singleAPKVersionCode = 80919999

// device is the handset apk-dl pretends to be. Play's answers depend on it:
// the SDK level decides compatibility and the ABI list decides which native
// libraries a split delivery would have contained.
type device struct {
	sdk          int
	model        string
	manufacturer string
	brand        string
	product      string
	deviceID     string
	fingerprint  string
	buildID      string
	release      string
	bootloader   string
	radio        string
	gsfVersion   int64
	platforms    []string
	locales      []string
	features     []string
	libraries    []string
	density      int
	width        int
	height       int
}

func defaultDevice(sdk int) device {
	return device{
		sdk:          sdk,
		model:        "Pixel 9a",
		manufacturer: "Google",
		brand:        "google",
		product:      "tegu",
		deviceID:     "tegu",
		fingerprint:  "google/tegu/tegu:15/BD4A.250405.003/13238919:user/release-keys",
		buildID:      "BD4A.250405.003",
		release:      "15",
		bootloader:   "tegu-16.0-13238451",
		radio:        "g5300t-241101-241226-B-12850354",
		gsfVersion:   251333035,
		// arm64-v8a first: Play reports compatibility for the most-preferred ABI.
		platforms: []string{"arm64-v8a", "armeabi-v7a", "x86_64"},
		locales:   []string{"en_US", "en_GB"},
		features: []string{
			"android.hardware.audio.output",
			"android.hardware.bluetooth",
			"android.hardware.bluetooth_le",
			"android.hardware.camera",
			"android.hardware.camera.autofocus",
			"android.hardware.faketouch",
			"android.hardware.location",
			"android.hardware.location.gps",
			"android.hardware.location.network",
			"android.hardware.microphone",
			"android.hardware.screen.landscape",
			"android.hardware.screen.portrait",
			"android.hardware.sensor.accelerometer",
			"android.hardware.sensor.compass",
			"android.hardware.sensor.gyroscope",
			"android.hardware.sensor.light",
			"android.hardware.sensor.proximity",
			"android.hardware.telephony",
			"android.hardware.touchscreen",
			"android.hardware.touchscreen.multitouch",
			"android.hardware.touchscreen.multitouch.jazzhand",
			"android.hardware.usb.host",
			"android.hardware.wifi",
			"android.software.activities_on_secondary_displays",
			"android.software.autofill",
			"android.software.backup",
			"android.software.credentials",
			"android.software.device_admin",
			"android.software.home_screen",
			"android.software.input_methods",
			"android.software.midi",
			"android.software.print",
			"android.software.secure_lock_screen",
			"android.software.verified_boot",
			"android.software.webview",
		},
		libraries: []string{
			"android.test.base",
			"android.test.mock",
			"android.test.runner",
			"com.android.future.usb.accessory",
			"com.android.location.provider",
			"com.google.android.gms",
			"javax.obex",
			"org.apache.http.legacy",
		},
		density: 420,
		width:   1080,
		height:  2424,
	}
}

func (d device) userAgent() string {
	return fmt.Sprintf("Android-Finsky (sdk=%d,versionCode=%d)", d.sdk, singleAPKVersionCode)
}

// checkinRequest asks Play for a fresh GSF ID: the anonymous device identity
// that pairs with any account token.
func (d device) checkinRequest() *gplay.AndroidCheckinRequest {
	return &gplay.AndroidCheckinRequest{
		Id:       proto.Int64(0),
		Version:  proto.Int32(3),
		Fragment: proto.Int32(0),
		Locale:   proto.String("en_US"),
		TimeZone: proto.String("UTC"),
		Checkin: &gplay.AndroidCheckinProto{
			Build: &gplay.AndroidBuildProto{
				Id:             proto.String(d.fingerprint),
				Product:        proto.String(d.product),
				Carrier:        proto.String(d.brand),
				Radio:          proto.String(d.radio),
				Bootloader:     proto.String(d.bootloader),
				Client:         proto.String("android-google"),
				Timestamp:      proto.Int64(time.Now().UnixMilli()),
				GoogleServices: proto.Int32(int32(d.gsfVersion)),
				Device:         proto.String(d.deviceID),
				SdkVersion:     proto.Int32(int32(d.sdk)),
				Model:          proto.String(d.model),
				Manufacturer:   proto.String(d.manufacturer),
				BuildProduct:   proto.String(d.product),
				OtaInstalled:   proto.Bool(false),
			},
			CellOperator: proto.String("310"),
			SimOperator:  proto.String("310"),
			Roaming:      proto.String("mobile-notroaming"),
		},
		DeviceConfiguration: d.deviceConfiguration(),
	}
}

func (d device) deviceConfiguration() *gplay.DeviceConfigurationProto {
	features := d.features
	cfg := &gplay.DeviceConfigurationProto{
		TouchScreen:            proto.Int32(3),
		Keyboard:               proto.Int32(1),
		Navigation:             proto.Int32(1),
		ScreenLayout:           proto.Int32(2),
		HasHardKeyboard:        proto.Bool(false),
		HasFiveWayNavigation:   proto.Bool(false),
		ScreenDensity:          proto.Int32(int32(d.density)),
		GlEsVersion:            proto.Int32(0x00030001),
		SystemSharedLibrary:    d.libraries,
		SystemAvailableFeature: features,
		NativePlatform:         d.platforms,
		SystemSupportedLocale:  d.locales,
		ScreenWidth:            proto.Int32(int32(d.width)),
		ScreenHeight:           proto.Int32(int32(d.height)),
		DeviceClass:            proto.Int32(0),
		MaxApkDownloadSizeMb:   proto.Int32(2048),
		SmallestScreenWidthDP:  proto.Int32(411),
		LowRamDevice:           proto.Int32(0),
		TotalMemoryBytes:       proto.Int64(8589935000),
		MaxNumOfCpuCores:       proto.Int32(8),
	}
	for _, f := range features {
		cfg.DeviceFeature = append(cfg.DeviceFeature, &gplay.DeviceFeature{
			Name:  proto.String(f),
			Value: proto.Int32(0),
		})
	}
	return cfg
}
