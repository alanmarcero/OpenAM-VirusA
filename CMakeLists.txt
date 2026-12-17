# OpenAM-VirusA: Hardware-Accurate Access Virus A Keyboard (OS 2.80) VST3 / AU / CLAP / LV2 / Standalone
cmake_minimum_required(VERSION 3.22)

if(APPLE)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "10.13" CACHE STRING "")
    if(NOT CMAKE_OSX_ARCHITECTURES)
        set(CMAKE_OSX_ARCHITECTURES "arm64;x86_64" CACHE STRING "")
    endif()
endif()
if(WIN32)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION")
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" PLUGIN_VERSION LIMIT_COUNT 1)
string(STRIP "${PLUGIN_VERSION}" PLUGIN_VERSION)
project(OpenAMVirusA VERSION ${PLUGIN_VERSION} LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_definitions(NOMINMAX)
endif()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(OpenAMSuite)
include(CTest)

option(OPENAM_VIRUSA_TRADEMARK_FREE "Replace VIRUS / access branding with OpenAM-VirusA" OFF)
set(OPENAM_VIRUSA_EMBED_ROM_PATH "" CACHE FILEPATH "Optional custom 512 KB Virus A ROM image to embed")
option(OPENAMVIRUSA_BUILD_TESTS "Build standalone C++17 ROM, hardware & UI tests" ON)
option(OPENAMVIRUSA_BUILD_PLUGIN "Build JUCE VST3 / AU / CLAP / LV2 / Standalone plugin" ON)
option(OPENAMVIRUSA_SNAPSHOT "Build OpenAMVirusAShot headless screenshot & verification tool" ON)

# Pure C++17 hardware emulator core (zero JUCE dependency)
add_library(virusa_core STATIC
    src/hw/VirusARomLoader.cpp
    src/hw/Sab80c535.cpp
    src/hw/Dsp56303.cpp
    src/hw/VirusABoard.cpp
)
set_target_properties(virusa_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(virusa_core PUBLIC src)
if(MSVC)
    target_compile_definitions(virusa_core PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(virusa_core PRIVATE /O2 /Oi /Ot /fp:precise /W3)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(virusa_core PRIVATE /clang:-O3)
    endif()
else()
    target_compile_options(virusa_core PRIVATE -O3 -ffp-contract=off -Wall -Wextra -Wshadow -iquote ${CMAKE_CURRENT_SOURCE_DIR})
endif()

if(OPENAMVIRUSA_BUILD_TESTS)
    add_executable(test_virusa_rom tests/test_virusa_rom.cpp)
    target_link_libraries(test_virusa_rom PRIVATE virusa_core)
    add_test(NAME test_virusa_rom COMMAND test_virusa_rom "${CMAKE_CURRENT_SOURCE_DIR}/roms/First_A_28.mid")

    add_executable(test_virusa_hw tests/test_virusa_hw.cpp)
    target_link_libraries(test_virusa_hw PRIVATE virusa_core)
    add_test(NAME test_virusa_hw COMMAND test_virusa_hw "${CMAKE_CURRENT_SOURCE_DIR}/roms/First_A_28.mid")
endif()

if(OPENAMVIRUSA_BUILD_PLUGIN)
    set(OPENAMVIRUSA_JUCE_DIR "" CACHE PATH "Path to local JUCE 8 checkout (empty: FetchContent from GitHub)")
    if(OPENAMVIRUSA_JUCE_DIR)
        add_subdirectory("${OPENAMVIRUSA_JUCE_DIR}" juce)
    else()
        include(FetchContent)
        FetchContent_Declare(juce
            GIT_REPOSITORY https://github.com/juce-framework/JUCE.git
            GIT_TAG 8.0.9
            GIT_SHALLOW TRUE)
        FetchContent_MakeAvailable(juce)
    endif()

    set(OPENAMVIRUSA_FORMATS VST3 Standalone)
    if(APPLE)
        list(APPEND OPENAMVIRUSA_FORMATS AU)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        list(APPEND OPENAMVIRUSA_FORMATS LV2)
    endif()

    juce_add_plugin(OpenAMVirusA
        PRODUCT_NAME "OpenAM-VirusA"
        COMPANY_NAME "Alan Marcero"
        BUNDLE_ID "com.alanmarcero.openamvirusa"
        LV2URI "https://github.com/alanmarcero/OpenAM-VirusA"
        PLUGIN_MANUFACTURER_CODE Amrc
        PLUGIN_CODE VirA
        FORMATS ${OPENAMVIRUSA_FORMATS}
        IS_SYNTH TRUE
        NEEDS_MIDI_INPUT TRUE
        NEEDS_MIDI_OUTPUT TRUE
        IS_MIDI_EFFECT FALSE
        EDITOR_WANTS_KEYBOARD_FOCUS TRUE
        COPY_PLUGIN_AFTER_BUILD FALSE
        VST3_CATEGORIES Instrument Synth
        AU_MAIN_TYPE kAudioUnitType_MusicDevice
        ICON_BIG "${CMAKE_CURRENT_SOURCE_DIR}/assets/icon.png"
        MICROPHONE_PERMISSION_ENABLED FALSE)

    juce_add_binary_data(OpenAMVirusAFonts
        NAMESPACE virusafonts
        HEADER_NAME VirusAFonts.h
        SOURCES
            fonts/ArchivoCondensed-Bold.ttf
            fonts/ArchivoSemiCondensed-Bold.ttf
            fonts/JetBrainsMono-Medium.ttf
            fonts/Michroma-Regular.ttf)
    set_target_properties(OpenAMVirusAFonts PROPERTIES POSITION_INDEPENDENT_CODE ON)

    set(VIRUSA_ROM_SOURCES
        roms/First_A_28.mid
        roms/second_A_28.mid)
    set(VIRUSA_ROM_DEFS OPENAM_VIRUSA_BUNDLED_ROM=1)
    if(OPENAM_VIRUSA_EMBED_ROM_PATH AND EXISTS "${OPENAM_VIRUSA_EMBED_ROM_PATH}")
        configure_file("${OPENAM_VIRUSA_EMBED_ROM_PATH}" "${CMAKE_BINARY_DIR}/virus_a_embed.bin" COPYONLY)
        list(APPEND VIRUSA_ROM_SOURCES "${CMAKE_BINARY_DIR}/virus_a_embed.bin")
        list(APPEND VIRUSA_ROM_DEFS OPENAM_VIRUSA_EMBED_ROM_BIN=1)
    endif()

    juce_add_binary_data(OpenAMVirusARoms
        NAMESPACE virusaroms
        HEADER_NAME VirusARoms.h
        SOURCES ${VIRUSA_ROM_SOURCES})
    set_target_properties(OpenAMVirusARoms PROPERTIES POSITION_INDEPENDENT_CODE ON)

    set(OPENAMVIRUSA_PLUGIN_SOURCES
        src/PluginProcessor.cpp
        src/PluginEditor.cpp
        src/ui/VirusALook.cpp
        src/ui/VirusAPanel.cpp
        src/ui/VirusADrawers.cpp
    )

    set(VIRUSA_BRAND_DEF OPENAM_VIRUSA_TRADEMARK_FREE=0)
    if(OPENAM_VIRUSA_TRADEMARK_FREE)
        set(VIRUSA_BRAND_DEF OPENAM_VIRUSA_TRADEMARK_FREE=1)
    endif()

    target_sources(OpenAMVirusA PRIVATE ${OPENAMVIRUSA_PLUGIN_SOURCES})
    target_include_directories(OpenAMVirusA PRIVATE src)
    target_compile_definitions(OpenAMVirusA PUBLIC
        JUCE_WEB_BROWSER=0
        JUCE_USE_CURL=0
        JUCE_VST3_CAN_REPLACE_VST2=0
        JUCE_DISPLAY_SPLASH_SCREEN=0
        JUCE_REPORT_APP_USAGE=0
        ${VIRUSA_ROM_DEFS}
        ${VIRUSA_BRAND_DEF})
    if(NOT MSVC)
        target_compile_options(OpenAMVirusA PRIVATE -iquote ${CMAKE_CURRENT_SOURCE_DIR})
    endif()
    target_link_libraries(OpenAMVirusA
        PRIVATE
            virusa_core
            OpenAMVirusAFonts
            OpenAMVirusARoms
            $<$<PLATFORM_ID:Linux>:atomic>
            juce::juce_audio_utils
            juce::juce_gui_extra
        PUBLIC
            juce::juce_recommended_config_flags)

    openam_configure_audio_drivers(OpenAMVirusA)
    openam_attach_low_latency_standalone(OpenAMVirusA "${CMAKE_CURRENT_SOURCE_DIR}/src/suite/LowLatencyStandaloneApp.cpp")
    openam_add_clap_target(OpenAMVirusA "com.alanmarcero.openamvirusa" instrument synthesizer polyphonic stereo)
    openam_sign_macos_bundles(OpenAMVirusA)

    if(OPENAMVIRUSA_SNAPSHOT)
        juce_add_console_app(OpenAMVirusAShot PRODUCT_NAME "OpenAMVirusAShot")
        target_sources(OpenAMVirusAShot PRIVATE tools/snapshot.cpp ${OPENAMVIRUSA_PLUGIN_SOURCES})
        target_include_directories(OpenAMVirusAShot PRIVATE src)
        target_compile_definitions(OpenAMVirusAShot PRIVATE
            JUCE_WEB_BROWSER=0
            JUCE_USE_CURL=0
            JUCE_DISPLAY_SPLASH_SCREEN=0
            JUCE_REPORT_APP_USAGE=0
            JUCE_STANDALONE_APPLICATION=1
            JucePlugin_Build_Standalone=0
            JUCE_MODAL_LOOPS_PERMITTED=1
            ${VIRUSA_ROM_DEFS}
            ${VIRUSA_BRAND_DEF})
        if(NOT MSVC)
            target_compile_options(OpenAMVirusAShot PRIVATE -iquote ${CMAKE_CURRENT_SOURCE_DIR})
        endif()
        target_link_libraries(OpenAMVirusAShot PRIVATE
            virusa_core
            OpenAMVirusAFonts
            OpenAMVirusARoms
            $<$<PLATFORM_ID:Linux>:atomic>
            juce::juce_audio_utils
            juce::juce_gui_extra
            juce::juce_recommended_config_flags)
        add_test(NAME test_virusa_ui_invariants COMMAND OpenAMVirusAShot --verify-ui)
    endif()

    if(OPENAMVIRUSA_BUILD_TESTS)
        juce_add_console_app(test_virusa_ui PRODUCT_NAME "test_virusa_ui")
        target_sources(test_virusa_ui PRIVATE tests/test_virusa_ui.cpp ${OPENAMVIRUSA_PLUGIN_SOURCES})
        target_include_directories(test_virusa_ui PRIVATE src)
        target_compile_definitions(test_virusa_ui PRIVATE
            JUCE_WEB_BROWSER=0
            JUCE_USE_CURL=0
            JUCE_DISPLAY_SPLASH_SCREEN=0
            JUCE_REPORT_APP_USAGE=0
            JUCE_STANDALONE_APPLICATION=1
            JucePlugin_Build_Standalone=0
            ${VIRUSA_ROM_DEFS}
            ${VIRUSA_BRAND_DEF})
        if(NOT MSVC)
            target_compile_options(test_virusa_ui PRIVATE -iquote ${CMAKE_CURRENT_SOURCE_DIR})
        endif()
        target_link_libraries(test_virusa_ui PRIVATE
            virusa_core
            OpenAMVirusAFonts
            OpenAMVirusARoms
            $<$<PLATFORM_ID:Linux>:atomic>
            juce::juce_audio_utils
            juce::juce_gui_extra
            juce::juce_recommended_config_flags)
        add_test(NAME test_virusa_ui COMMAND test_virusa_ui)
    endif()
endif()
