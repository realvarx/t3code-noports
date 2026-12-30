Pod::Spec.new do |s|
  s.name = 'T3Noports'
  s.version = '1.0.0'
  s.summary = 'Embedded headless Flutter NoPorts (Atsign) post-quantum E2EE tunnel engine.'
  s.description = 'Embeds noports_core inside a headless Flutter engine bound strictly to 127.0.0.1 for T3 Code mobile.'
  s.author = 'T3 Tools'
  s.homepage = 'https://t3tools.com'
  s.platform = :ios, '18.0'
  s.source = { :path => '.' }
  s.static_framework = true
  s.dependency 'ExpoModulesCore'
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
  }
  s.source_files = '*.swift'

  vendor_root = File.join(__dir__, 'Vendor')
  has_debug = Dir.exist?(File.join(vendor_root, 'Debug', 'Flutter.xcframework')) &&
              Dir.exist?(File.join(vendor_root, 'Debug', 'App.xcframework'))
  has_release = Dir.exist?(File.join(vendor_root, 'Release', 'Flutter.xcframework')) &&
                Dir.exist?(File.join(vendor_root, 'Release', 'App.xcframework'))

  if ENV['T3_NOPORTS_REQUIRE_IOS_ENGINE'] == '1' && !has_debug && !has_release
    raise 'T3Noports iOS Flutter XCFrameworks are missing. Run apps/mobile/modules/t3-noports/scripts/build-flutter-ios.sh before pod install.'
  end

  if ENV['T3_NOPORTS_IOS_FLAVOR'] == 'Release' || ENV['CONFIGURATION'] == 'Release' || ENV['EAS_BUILD_PROFILE'] == 'production'
    if has_release
      s.vendored_frameworks = [
        'Vendor/Release/Flutter.xcframework',
        'Vendor/Release/App.xcframework',
      ]
    elsif ENV['T3_NOPORTS_REQUIRE_IOS_ENGINE'] == '1'
      raise 'T3Noports Release XCFrameworks are required for Release builds but were not found.'
    end
  elsif has_debug
    s.vendored_frameworks = [
      'Vendor/Debug/Flutter.xcframework',
      'Vendor/Debug/App.xcframework',
    ]
  elsif has_release
    s.vendored_frameworks = [
      'Vendor/Release/Flutter.xcframework',
      'Vendor/Release/App.xcframework',
    ]
  end
end
