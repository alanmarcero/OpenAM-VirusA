# OpenAM-VirusA: Hardware-Accurate Virus A Keyboard (OS 2.80) VST3 / AU / CLAP / LV2 / Standalone
cmake_minimum_required(VERSION 3.22)

if(APPLE)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "11.0" CACHE STRING "")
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
    add_compile_options(/Zc:lambda)
endif()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(OpenAMSuite)
include(CTest)

option(OPENAM_VIRUSA_DEBRAND "Use OpenAM / Virus A faceplate silkscreen branding" ON)
option(OPENAM_VIRUSA_TRADEMARK_FREE "Use OpenAM / Virus A faceplate silkscreen branding" ON)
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
    target_compile_options(virusa_core PRIVATE
        $<$<NOT:$<CONFIG:Debug>>:/O2>
        $<$<NOT:$<CONFIG:Debug>>:/Oi>
        $<$<NOT:$<CONFIG:Debug>>:/Ot>
        /fp:precise /W3)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(virusa_core PRIVATE $<$<NOT:$<CONFIG:Debug>>:/clang:-O3>)
    endif()
else()
    target_compile_options(virusa_core PRIVATE
        $<$<NOT:$<CONFIG:Debug>>:-O3>
        -ffp-contract=off -Wall -Wextra -Wshadow -iquote "${CMAKE_CURRENT_SOURCE_DIR}")
endif()

if(OPENAMVIRUSA_BUILD_TESTS)
    add_executable(test_virusa_rom tests/test_virusa_rom.cpp)
    target_link_libraries(test_virusa_rom PRIVATE virusa_core)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/roms/First_A_28.mid")
        add_test(NAME test_virusa_rom COMMAND test_virusa_rom "${CMAKE_CURRENT_SOURCE_DIR}/roms/First_A_28.mid")
    else()
        add_test(NAME test_virusa_rom COMMAND test_virusa_rom)
    endif()

    add_executable(test_virusa_hw tests/test_virusa_hw.cpp)
    target_link_libraries(test_virusa_hw PRIVATE virusa_core)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/roms/First_A_28.mid")
        add_test(NAME test_virusa_hw COMMAND test_virusa_hw "${CMAKE_CURRENT_SOURCE_DIR}/roms/First_A_28.mid")
    else()
        add_test(NAME test_virusa_hw COMMAND test_virusa_hw)
    endif()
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
        MICROPHONE_PERMISSION_ENABLED TRUE
        MICROPHONE_PERMISSION_TEXT "OpenAM-VirusA uses audio input to process external audio through the EXT IN input.")

    juce_add_binary_data(OpenAMVirusAFonts
        NAMESPACE virusafonts
        HEADER_NAME VirusAFonts.h
        SOURCES
            fonts/ArchivoCondensed-Bold.ttf
            fonts/ArchivoSemiCondensed-Bold.ttf
            fonts/JetBrainsMono-Medium.ttf
            fonts/Michroma-Regular.ttf)
    set_target_properties(OpenAMVirusAFonts PROPERTIES POSITION_INDEPENDENT_CODE ON)

    set(VIRUSA_ROM_DEFS)
    set(VIRUSA_ROM_LIBS)
    if(OPENAM_VIRUSA_EMBED_ROM_PATH)
        if(NOT EXISTS "${OPENAM_VIRUSA_EMBED_ROM_PATH}")
            message(FATAL_ERROR "OPENAM_VIRUSA_EMBED_ROM_PATH does not exist: ${OPENAM_VIRUSA_EMBED_ROM_PATH}")
        endif()
        configure_file("${OPENAM_VIRUSA_EMBED_ROM_PATH}" "${CMAKE_CURRENT_BINARY_DIR}/virus_a_embed.bin" COPYONLY)
        juce_add_binary_data(OpenAMVirusARoms
            NAMESPACE virusaroms
            HEADER_NAME VirusARoms.h
            SOURCES "${CMAKE_CURRENT_BINARY_DIR}/virus_a_embed.bin")
        set_target_properties(OpenAMVirusARoms PROPERTIES POSITION_INDEPENDENT_CODE ON)
        list(APPEND VIRUSA_ROM_DEFS OPENAM_VIRUSA_EMBED_ROM_BIN=1)
        list(APPEND VIRUSA_ROM_LIBS OpenAMVirusARoms)
    endif()

    juce_add_binary_data(OpenAMVirusAPresets
        NAMESPACE virusapresets
        HEADER_NAME VirusAPresets.h
        SOURCES
            presets/Alan_M_VirusA_Bank_A_AllStars.syx
            presets/Alan_M_VirusA_Bank_B_Phatty_TI.syx)
    set_target_properties(OpenAMVirusAPresets PROPERTIES POSITION_INDEPENDENT_CODE ON)

    set(OPENAMVIRUSA_PLUGIN_SOURCES
        src/PluginProcessor.cpp
        src/PluginEditor.cpp
        src/ui/VirusALook.cpp
        src/ui/VirusAPanel.cpp
        src/ui/VirusADrawers.cpp
    )

    set(VIRUSA_BRAND_DEF OPENAM_VIRUSA_DEBRAND=1 OPENAM_VIRUSA_TRADEMARK_FREE=1)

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
        target_compile_options(OpenAMVirusA PRIVATE -iquote "${CMAKE_CURRENT_SOURCE_DIR}")
    endif()
    target_link_libraries(OpenAMVirusA
        PRIVATE
            virusa_core
            OpenAMVirusAFonts
            ${VIRUSA_ROM_LIBS}
            OpenAMVirusAPresets
            $<$<PLATFORM_ID:Linux>:atomic>
            juce::juce_audio_utils
            juce::juce_gui_extra
        PUBLIC
            juce::juce_recommended_config_flags)

    openam_configure_audio_drivers(OpenAMVirusA)
    openam_attach_low_latency_standalone(OpenAMVirusA "${CMAKE_CURRENT_SOURCE_DIR}/src/suite/LowLatencyStandaloneApp.cpp")
    openam_add_clap_target(OpenAMVirusA "com.alanmarcero.openamvirusa" instrument synthesizer polyphonic stereo)
    openam_sign_macos_bundles(OpenAMVirusA)

    # Reuse OpenAMVirusA's _SharedCode static archive so plugin sources and JUCE modules compile once.
    function(openam_virusa_add_console_tool TARGET_NAME SOURCE_FILE)
        add_executable(${TARGET_NAME} "${SOURCE_FILE}")
        target_include_directories(${TARGET_NAME} PRIVATE
            $<TARGET_PROPERTY:OpenAMVirusA,INCLUDE_DIRECTORIES>)
        target_compile_definitions(${TARGET_NAME} PRIVATE
            JucePlugin_Build_Standalone=0
            $<$<PLATFORM_ID:Windows>:_CONSOLE=1>)
        set_target_properties(${TARGET_NAME} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/${TARGET_NAME}_artefacts/$<CONFIG>"
            C_VISIBILITY_PRESET hidden
            CXX_VISIBILITY_PRESET hidden
            VISIBILITY_INLINES_HIDDEN TRUE)
        if(NOT MSVC)
            target_compile_options(${TARGET_NAME} PRIVATE -iquote "${CMAKE_CURRENT_SOURCE_DIR}")
        endif()
        target_link_libraries(${TARGET_NAME} PRIVATE OpenAMVirusA)
    endfunction()

    if(OPENAMVIRUSA_SNAPSHOT)
        openam_virusa_add_console_tool(OpenAMVirusAShot tools/snapshot.cpp)
        add_test(NAME test_virusa_ui_invariants COMMAND OpenAMVirusAShot --verify-ui)
    endif()

    if(OPENAMVIRUSA_BUILD_TESTS)
        openam_virusa_add_console_tool(test_virusa_ui tests/test_virusa_ui.cpp)
        target_link_libraries(test_virusa_ui PRIVATE OpenAMVirusAPresets)
        add_test(NAME test_virusa_ui COMMAND test_virusa_ui)
    endif()
endif()
