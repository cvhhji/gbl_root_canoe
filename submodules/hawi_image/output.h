#ifndef HAWI_IMAGE_OUTPUT_H
#define HAWI_IMAGE_OUTPUT_H
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#ifndef O_BINARY
#define O_BINARY 0
#endif
static FILE *hawi_output(const char *path) {
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_BINARY,0600);
    if(fd<0)return NULL;
    FILE *file=fdopen(fd,"wb");
    if(!file) { close(fd);unlink(path); }
    return file;
}
#endif
