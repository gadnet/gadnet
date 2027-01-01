#!/bin/sh
set -eu
source_dir=$1
apk add --no-cache libstdc++ libgomp
apk add --no-cache --virtual .gadnet-whisper-build build-base cmake
printf '\nadd_subdirectory(gadnet-worker)\n' >> "$source_dir/CMakeLists.txt"
cmake -S "$source_dir" -B "$source_dir/build-native" \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
    -DGGML_NATIVE=OFF -DWHISPER_BUILD_TESTS=OFF -DWHISPER_BUILD_SERVER=OFF
CMAKE_BUILD_PARALLEL_LEVEL="${CMAKE_BUILD_PARALLEL_LEVEL:-2}" \
    cmake --build "$source_dir/build-native" --target whisper-cli gadnet-whisper-worker
install -D -m755 "$source_dir/build-native/bin/whisper-cli" /usr/local/bin/whisper-cli
install -D -m755 "$source_dir/build-native/bin/gadnet-whisper-worker" /usr/local/bin/gadnet-whisper-worker
/usr/local/bin/whisper-cli --version
apk del .gadnet-whisper-build
