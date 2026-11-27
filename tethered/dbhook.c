#define _GNU_SOURCE
#include <stdio.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/socket.h>
#include <string.h>
static int dbfd=-1;
static void dump(int fd,const void*sa,int sal){
    if(!sa||sal<2)return;
    FILE*bf=fopen("/data/local/tmp/db.bin","a");
    if(bf){fwrite(&fd,4,1,bf);fwrite(&sal,4,1,bf);fwrite(sa,1,sal,bf);fclose(bf);}
    dbfd=fd;
}
ssize_t sendto(int fd,const void*b,size_t n,int f,const struct sockaddr*sa,socklen_t sl){
    static ssize_t(*r)(int,const void*,size_t,int,const struct sockaddr*,socklen_t);
    if(!r)r=dlsym(RTLD_NEXT,"sendto");
    if(n<=16&&sa)dump(fd,sa,sl);
    return r(fd,b,n,f,sa,sl);
}
ssize_t sendmsg(int fd,const struct msghdr*m,int f){
    static ssize_t(*r)(int,const struct msghdr*,int);
    if(!r)r=dlsym(RTLD_NEXT,"sendmsg");
    if(m->msg_name&&m->msg_iovlen&&m->msg_iov[0].iov_len<=16)dump(fd,m->msg_name,m->msg_namelen);
    return r(fd,m,f);
}
ssize_t send(int fd,const void*b,size_t n,int f){
    static ssize_t(*r)(int,const void*,size_t,int);
    static struct sockaddr_storage ss;static socklen_t sl=sizeof ss;
    if(!r)r=dlsym(RTLD_NEXT,"send");
    if(n<=16&&fd!=dbfd){sl=sizeof ss;
        if(getpeername(fd,(struct sockaddr*)&ss,&sl)==0)dump(fd,&ss,sl);}
    return r(fd,b,n,f);
}
void __assert_fail(const char*a,const char*b,int c,const char*d){}
void __assert(const char*a,const char*b,int c){}
