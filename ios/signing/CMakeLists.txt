# An empty app with rivt's bundle id. ios/build.sh builds it with Xcode's
# automatic signing to get a provisioning profile for the connected device,
# then signs the real app (built with Ninja) with that profile.
cmake_minimum_required(VERSION 3.20)
project(rivt_signing C)
file(WRITE ${CMAKE_BINARY_DIR}/main.c "int main(void) { return 0; }\n")
add_executable(stub MACOSX_BUNDLE ${CMAKE_BINARY_DIR}/main.c)
# xcodebuild only registers the device when it builds a scheme.
set_target_properties(stub PROPERTIES
    XCODE_GENERATE_SCHEME ON
    MACOSX_BUNDLE_GUI_IDENTIFIER ${RIVT_BUNDLE_ID}
    XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER ${RIVT_BUNDLE_ID}
    XCODE_ATTRIBUTE_DEVELOPMENT_TEAM ${RIVT_TEAM}
    XCODE_ATTRIBUTE_CODE_SIGN_STYLE Automatic
    XCODE_ATTRIBUTE_CODE_SIGN_IDENTITY "Apple Development"
    XCODE_ATTRIBUTE_TARGETED_DEVICE_FAMILY "1,2")
