#include "output.h"
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static uint8_t *image;
static uint32_t image_bytes, cluster_bytes, data_at, next_cluster;
static uint8_t *fat;
int hawi_update_menu(int argc,char **argv);
static void fail(const char *s) { fprintf(stderr,"error: %s\n",s); exit(1); }
static void w16(uint8_t *p,uint16_t v) { p[0]=v;p[1]=v>>8; }
static void w32(uint8_t *p,uint32_t v) { w16(p,v);w16(p+2,v>>16); }
static uint8_t *cluster(uint32_t n) {
    uint64_t at=(uint64_t)data_at+(uint64_t)(n-2)*cluster_bytes;
    if(n<2 || at+cluster_bytes>image_bytes)fail("FAT capacity exceeded");
    return image+at;
}
static uint32_t entry(uint8_t *directory,unsigned index,const char *name,uint8_t attr,const uint8_t *bytes,uint32_t size) {
    uint32_t first=next_cluster, blocks=(size+cluster_bytes-1)/cluster_bytes;
    if(!blocks)blocks=1;
    for(uint32_t i=0;i<blocks;i++) {
        uint32_t n=next_cluster++;
        uint8_t *out=cluster(n);
        w16(fat+n*2,i+1<blocks?(uint16_t)(n+1):0xffff);
        if(bytes) {
            uint32_t used=i*cluster_bytes, count=size-used;
            if(count>cluster_bytes)count=cluster_bytes;
            memcpy(out,bytes+used,count);
        }
    }
    uint8_t *e=directory+index*32;
    memcpy(e,name,11);e[11]=attr;w16(e+26,first);w32(e+28,(attr&16)?0:size);
    return first;
}
int main(int argc,char **argv) {
    int settings=argc==3 && !strcmp(argv[1],"settings");
    if(!settings)return hawi_update_menu(argc,argv);
    image_bytes=8u*1024*1024;image=calloc(1,image_bytes);if(!image)fail("out of memory");
    uint32_t sectors=image_bytes/512, spc=1, fatsz=0, clusters=0;
    for(;;spc*=2) {
        fatsz=1;
        for(unsigned i=0;i<16;i++) {
            clusters=(sectors-1-32-2*fatsz)/spc;
            uint32_t needed=((clusters+2)*2+511)/512;
            if(needed==fatsz)break;
            if(needed<fatsz)break;
            fatsz=needed;
        }
        clusters=(sectors-1-32-2*fatsz)/spc;
        if(clusters>=4085 && clusters<65525)break;
        if(spc>=128)fail("unsupported FAT geometry");
    }
    memcpy(image,"\xeb\x3c\x90HAWI    ",11);w16(image+11,512);image[13]=(uint8_t)spc;
    w16(image+14,1);image[16]=2;w16(image+17,512);
    if(sectors<65536)w16(image+19,sectors);else w32(image+32,sectors);
    image[21]=0xf8;w16(image+22,fatsz);w16(image+24,32);w16(image+26,64);
    image[36]=0x80;image[38]=0x29;w32(image+39,0x48574931);
    memcpy(image+43,"HAWISET    ",11);memcpy(image+54,"FAT16   ",8);
    image[510]=0x55;image[511]=0xaa;fat=image+512;w16(fat,0xfff8);w16(fat+2,0xffff);
    uint8_t *root=image+(1+2*fatsz)*512;
    memcpy(root,"HAWISET    ",11);root[11]=8;
    data_at=(1+2*fatsz+32)*512;cluster_bytes=spc*512;next_cluster=2;
    entry(root,1,"STORE   ID ",0x20,(const uint8_t *)"HAWISTORE1",10);
    entry(root,2,"SETTINGSBIN",0x20,NULL,3072);
    memcpy(image+(1+fatsz)*512,fat,fatsz*512);
    FILE *out=hawi_output(argv[2]);if(!out)fail("output must be a new writable file");
    if(fwrite(image,1,image_bytes,out)!=image_bytes || fclose(out))fail("output write failed");
    free(image);puts("Settings image ready");return 0;
}
