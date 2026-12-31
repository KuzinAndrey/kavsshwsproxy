#!/bin/sh

set -xe

CWD=$(pwd)
RP=$(realpath $0)
DIR=$(dirname $RP)
if [ -x "$DIR/kavsshwsplayer" ]; then rm "$DIR/kavsshwsplayer"; fi

# build libevent
LED="$DIR/libevent/build/lib"
LE1="libevent.a"
LE2="libevent_openssl.a"
if [ ! -r $LED/$LE1 ]; then
	rm -rf $DIR/libevent
	cd $DIR
	git clone https://github.com/libevent/libevent \
		&& cd libevent \
		&& mkdir build \
		&& cd build \
		&& cmake .. \
		&& make
	[ ! -r $LED/$LE1 ] && echo "Can't build libevent" && exit 1
fi
cd $DIR

#GDB="-ggdb"
GDB="-s -O2"
#VG="valgrind --leak-check=full --show-leak-kinds=all"
VG=""

gcc -Wall $GDB -pthread -pedantic \
	-I./libevent/include \
	-o ./kavsshwsplayer kavsshwsplayer.c \
	$LED/$LE1 $LED/$LE2 \
	-lz -lcrypto -lssl -ljson-c

#[ -x ./kavsshwsplayer ] && $VG ./kavsshwsplayer -f
