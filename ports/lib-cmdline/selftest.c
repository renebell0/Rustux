#include <stdio.h>
#include <string.h>
#include <limits.h>
#include "cmdline_core.c"
static int fails;
#define CK(c) do{ if(!(c)){fails++;printf("FAIL %d: %s\n",__LINE__,#c);} }while(0)
int main(void){
    char b[128]; char *p; int v; int ints[32];

    /* get_option */
    strcpy(b,"5"); p=b; CK(get_option(&p,&v)==1); CK(v==5); CK(*p==0);
    strcpy(b,"5,6"); p=b; CK(get_option(&p,&v)==2); CK(v==5); CK(*p=='6');
    strcpy(b,"1-4"); p=b; CK(get_option(&p,&v)==3); CK(v==1); CK(*p=='-');
    strcpy(b,"a"); p=b; CK(get_option(&p,&v)==0); CK(p==b);
    strcpy(b,"-3"); p=b; CK(get_option(&p,&v)==1); CK(v==-3);
    strcpy(b,""); p=b; CK(get_option(&p,&v)==0);
    strcpy(b,"0x10"); p=b; CK(get_option(&p,&v)==1); CK(v==16);
    strcpy(b,"010"); p=b; CK(get_option(&p,&v)==1); CK(v==8);
    strcpy(b,"-"); p=b; CK(get_option(&p,&v)==0); CK(p==b+1); /* '-' consumed */
    strcpy(b,"4294967296"); p=b; CK(get_option(&p,&v)==1); CK(v==0); /* wraps to int */
    strcpy(b,"-2147483649"); p=b; CK(get_option(&p,&v)==1); CK(v==2147483647); /* neg of wrapped */

    /* get_options: range expansion */
    memset(ints,0xAA,sizeof(ints));
    strcpy(b,"1-4"); CK(get_options(b,8,ints)-b==3); CK(ints[0]==4);
    CK(ints[1]==1&&ints[2]==2&&ints[3]==3&&ints[4]==4);
    /* comma list */
    strcpy(b,"5,6,7"); CK(get_options(b,8,ints)-b==5); CK(ints[0]==3);
    CK(ints[1]==5&&ints[2]==6&&ints[3]==7);
    /* range wider than array: fills exactly, count=nints-1 written */
    memset(ints,0xAA,sizeof(ints));
    strcpy(b,"1-9"); char *e=get_options(b,3,ints);
    CK(ints[0]==2); CK(ints[1]==1&&ints[2]==2); CK(e-b>1);
    /* validate mode: nints=0 -> ints[0]=count */
    memset(ints,0xAA,sizeof(ints));
    strcpy(b,"2,4,6,8"); get_options(b,0,ints); CK(ints[0]==4);
    strcpy(b,"3-6"); get_options(b,0,ints); CK(ints[0]==4);
    /* descending range: range_nums<0 -> halt, lower bound retained */
    memset(ints,0xAA,sizeof(ints));
    strcpy(b,"5-3"); get_options(b,8,ints); CK(ints[0]==0); CK(ints[1]==5); /* failed range uncouples count */
    /* halted by non-number */
    strcpy(b,"7,z,9"); get_options(b,8,ints); CK(ints[0]==1); CK(ints[1]==7);
    /* negative in list */
    strcpy(b,"-2,4"); get_options(b,8,ints); CK(ints[0]==2); CK(ints[1]==-2); CK(ints[2]==4);

    /* memparse */
    char *rp;
    CK(memparse("1K",&rp)==1024); CK(*rp==0);
    CK(memparse("2M",&rp)==2*1024*1024);
    CK(memparse("3G",&rp)==3ULL*1024*1024*1024);
    CK(memparse("1T",&rp)==1ULL<<40);
    CK(memparse("1P",&rp)==1ULL<<50);
    CK(memparse("1E",&rp)==1ULL<<60);
    CK(memparse("1KB",&rp)==1024); CK(*rp=='B'); /* only suffix consumed */
    CK(memparse("99999999999999999999E",&rp)==ULLONG_MAX);
    CK(memparse("0x1000G",&rp)==(0x1000ULL<<30));
    CK(memparse("5x",&rp)==5); CK(*rp=='x');
    CK(memparse("K",&rp)==0); CK(*rp=='K'); /* no digits -> suffix not consumed */
    CK(memparse("-1K",&rp)==0); /* '-' -> parse fails at ptr, no suffix */

    /* parse_option_str */
    CK(parse_option_str("a,b,opt,c","opt"));
    CK(!parse_option_str("opt=x,o2","opt")); /* "=" not a segment terminator */
    CK(!parse_option_str("xopt,opt2","opt")); /* prefix match but next char not ,/NUL */
    CK(parse_option_str(",opt,","opt"));
    CK(!parse_option_str("foo,bar","opt"));

    /* next_arg */
    char *pa,*va,*rest;
    strcpy(b,"foo=bar baz=qux"); rest=next_arg(b,&pa,&va);
    CK(!strcmp(pa,"foo")); CK(!strcmp(va,"bar")); CK(!strcmp(rest,"baz=qux"));
    rest=next_arg(rest,&pa,&va); CK(!strcmp(pa,"baz")); CK(!strcmp(va,"qux")); CK(*rest==0);
    strcpy(b,"foo=\"a b\" x"); rest=next_arg(b,&pa,&va);
    CK(!strcmp(pa,"foo")); CK(!strcmp(va,"a b")); CK(!strcmp(rest,"x"));
    strcpy(b,"\"arg sp\" tail"); rest=next_arg(b,&pa,&va);
    CK(!strcmp(pa,"arg sp")); CK(va==NULL); CK(!strcmp(rest,"tail"));
    strcpy(b,"f= rest"); next_arg(b,&pa,&va); CK(!strcmp(va,"")); /* empty val */
    strcpy(b,"a=b=c"); next_arg(b,&pa,&va); CK(!strcmp(pa,"a")); CK(!strcmp(va,"b=c"));
    strcpy(b,"x=\"y\" z"); next_arg(b,&pa,&va); CK(!strcmp(pa,"x")); CK(!strcmp(va,"y"));
    strcpy(b,"  lead"); rest=next_arg(b,&pa,&va); CK(rest-b==2); /* leading sp ends arg at 0 */

    printf(fails?"selftest: %d FAILS\n":"selftest: PASS\n",fails);
    return fails;
}
