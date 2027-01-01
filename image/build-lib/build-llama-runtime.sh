#!/bin/sh
set -eu
source_dir=$1
output_file=$2
mkdir -p "$source_dir/tmp"
TMPDIR="$source_dir/tmp"
export TMPDIR
cmake -S "$source_dir" -B "$source_dir/build" \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
    -DGGML_NATIVE=OFF -DGGML_CPU_ARM_ARCH=armv8.2-a+dotprod+fp16 \
    -DGGML_OPENMP=OFF -DGGML_BLAS=ON -DGGML_BLAS_VENDOR=OpenBLAS \
    -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
    -DLLAMA_BUILD_SERVER=ON -DLLAMA_BUILD_IS_DEV=OFF \
    -DLLAMA_BUILD_UI=OFF -DLLAMA_USE_PREBUILT_UI=OFF \
    -DLLAMA_CONNECT=OFF -DLLAMA_SUBPROCESS=OFF -DLLAMA_OPENSSL=OFF
CMAKE_BUILD_PARALLEL_LEVEL="${CMAKE_BUILD_PARALLEL_LEVEL:-4}" \
    cmake --build "$source_dir/build" --target llama-server
install -D -m755 "$source_dir/build/bin/llama-server" "$output_file"
"$output_file" --version
