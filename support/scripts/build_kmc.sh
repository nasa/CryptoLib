#!/bin/bash -i
#
# Convenience script for CryptoLib development
# Will build in current directory
#
#  ./build_kmc.sh
#

SCRIPT_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )
source $SCRIPT_DIR/env.sh

rm $BASE_DIR/CMakeCache.txt

mkdir $BASE_DIR/build
cd $BASE_DIR/build

cmake $BASE_DIR -DCODECOV=1 -DDEBUG=1 -DCRYPTO_KMC=1 -DCRYPTO_LIBGCRYPT=1 -DKEY_KMC=1 -DKEY_INTERNAL=1 -DMC_DISABLED=1 -DMC_INTERNAL=1 -DSA_MARIADB=1 -DSA_INTERNAL=1 -DTEST=1 -DSA_FILE=1 -DKMC_MDB_DB=1 && make && make test
