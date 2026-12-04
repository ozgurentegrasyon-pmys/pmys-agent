set -eu
cd /work
export PATH=/opt/python/cp311-cp311/bin:/opt/rh/devtoolset-10/root/usr/bin:/usr/local/bin:/usr/bin:/bin
export PYTHONPATH=/work/build-python
export PKG_CONFIG_PATH=/work/build-pkgconfig
export HOME=/tmp
export CMAKE_BUILD_PARALLEL_LEVEL=${CMAKE_BUILD_PARALLEL_LEVEL:-2}
export CMAKE_GENERATOR="Unix Makefiles"
export SOURCE_DATE_EPOCH=1735689600
export CC=gcc
export CXX=g++
export CFLAGS="-O2 -march=x86-64 -mtune=generic"
export CXXFLAGS="$CFLAGS"
mkdir -p build-pkgconfig compiled
ln -sf cblas-openblas.h debblas/usr/include/x86_64-linux-gnu/cblas.h
cat > build-pkgconfig/openblas.pc <<'PC'
prefix=/work/debblas/usr
libdir=${prefix}/lib/x86_64-linux-gnu
includedir=${prefix}/include/x86_64-linux-gnu
Name: OpenBLAS
Description: OpenBLAS
Version: 0.3.5
Libs: -L${libdir} -lopenblas
Cflags: -I${includedir}
PC
export CMAKE_ARGS="-DGGML_NATIVE=OFF -DGGML_AVX=OFF -DGGML_AVX2=OFF -DGGML_FMA=OFF -DGGML_BMI2=OFF -DGGML_F16C=OFF -DGGML_SSE42=OFF -DGGML_OPENMP=OFF -DGGML_BLAS=ON -DGGML_BLAS_VENDOR=OpenBLAS -DBLA_PREFER_PKGCONFIG=ON -DBLA_PKGCONFIG_BLAS=openblas -DBLAS_INCLUDE_DIRS=/work/debblas/usr/include/x86_64-linux-gnu -DGGML_LLAMAFILE=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_TOOLS=OFF -DLLAMA_BUILD_SERVER=OFF -DCMAKE_SHARED_LINKER_FLAGS=-Wl,--allow-shlib-undefined -DLLAVA_BUILD=OFF"
python -m pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir --wheel-dir /work/compiled --verbose /work/src/llama_cpp_python-0.3.16
