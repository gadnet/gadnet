#!/bin/sh
set -eu
source_dir=$1
output_prefix=${2:-/usr/local}
apk add --no-cache onnxruntime espeak-ng
apk add --no-cache --virtual .gadnet-piper-build build-base cmake onnxruntime-dev espeak-ng-dev
mkdir -p "$source_dir/native"
cp "$source_dir/piper-native.cmake" "$source_dir/native/CMakeLists.txt"
cmake -S "$source_dir/native" -B "$source_dir/build-native" \
    -DPIPER_SOURCE="$source_dir" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$output_prefix"
CMAKE_BUILD_PARALLEL_LEVEL="${CMAKE_BUILD_PARALLEL_LEVEL:-2}" \
    cmake --build "$source_dir/build-native"
cmake --install "$source_dir/build-native"
ln -sfn /usr/share/espeak-ng-data "$output_prefix/bin/espeak-ng-data"
apk del .gadnet-piper-build
"$output_prefix/bin/piper" --version
