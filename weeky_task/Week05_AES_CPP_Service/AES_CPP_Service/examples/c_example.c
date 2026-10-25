#include "aeslab_c_api.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    const uint8_t key[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    const uint8_t iv[16]  = {16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31};
    const uint8_t p[] = "C caller -> C++ AES shared library";
    uint8_t* out=NULL; size_t out_len=0; char error[512]={0};
    int rc = aeslab_run("CTR","encrypt",key,16,NULL,0,p,sizeof(p)-1,iv,16,NULL,0,NULL,0,NULL,0,1,128,16,13,&out,&out_len,error,sizeof(error));
    if (rc) { fprintf(stderr,"%s\n",error); return 1; }
    printf("cipher token length = %zu\n",out_len);
    aeslab_free_buffer(out);
    return 0;
}
