/* minjson.h - tiny self-contained JSON parser (header-only, static).
 * Supports objects/arrays/strings/numbers/bool/null. ASCII-oriented. */
#ifndef MINJSON_H
#define MINJSON_H
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

typedef enum { MJ_NULL, MJ_BOOL, MJ_NUM, MJ_STR, MJ_ARR, MJ_OBJ } mj_type;
typedef struct mj_val {
    mj_type t; char *str; double num; int b;
    struct mj_val **items; char **keys; size_t n;
} mj_val;

typedef struct { const char *s; size_t i, len; } mj_p;

static void mj__skip(mj_p *p){ while(p->i<p->len){ char c=p->s[p->i];
    if(c==' '||c=='\t'||c=='\n'||c=='\r')p->i++; else break; } }

typedef struct { char *p; size_t len, cap; } mj__sb;
static void mj__put(mj__sb *b, char c){
    if(b->len+1>b->cap){ size_t nc=b->cap?b->cap*2:32; b->p=(char*)realloc(b->p,nc); b->cap=nc; }
    b->p[b->len++]=c;
}
static char *mj__str(mj_p *p){
    p->i++; mj__sb b={0};
    while(p->i<p->len){ char c=p->s[p->i++];
        if(c=='"'){ mj__put(&b,0); return b.p; }
        if(c=='\\' && p->i<p->len){ char e=p->s[p->i++];
            switch(e){ case 'n':mj__put(&b,'\n');break; case 't':mj__put(&b,'\t');break;
                case 'r':mj__put(&b,'\r');break; case '"':mj__put(&b,'"');break;
                case '\\':mj__put(&b,'\\');break; case '/':mj__put(&b,'/');break;
                case 'u': if(p->i+4<=p->len){ char h[5]={p->s[p->i],p->s[p->i+1],p->s[p->i+2],p->s[p->i+3],0};
                              p->i+=4; long v=strtol(h,0,16); mj__put(&b, v<128?(char)v:'?'); } break;
                default: mj__put(&b,e); }
        } else mj__put(&b,c);
    }
    mj__put(&b,0); return b.p;
}
static mj_val *mj__new(mj_type t){ mj_val *v=(mj_val*)calloc(1,sizeof(mj_val)); v->t=t; return v; }

static mj_val *mj_parse_val(mj_p *p){
    mj__skip(p); if(p->i>=p->len) return NULL;
    char c=p->s[p->i];
    if(c=='"'){ mj_val *v=mj__new(MJ_STR); v->str=mj__str(p); return v; }
    if(c=='{'){ mj_val *v=mj__new(MJ_OBJ); p->i++; mj__skip(p);
        if(p->i<p->len&&p->s[p->i]=='}'){p->i++;return v;}
        while(p->i<p->len){ mj__skip(p); if(p->s[p->i]!='"')break;
            char *k=mj__str(p); mj__skip(p); if(p->i<p->len&&p->s[p->i]==':')p->i++;
            mj_val *val=mj_parse_val(p);
            v->items=(mj_val**)realloc(v->items,(v->n+1)*sizeof(mj_val*));
            v->keys=(char**)realloc(v->keys,(v->n+1)*sizeof(char*));
            v->items[v->n]=val; v->keys[v->n]=k; v->n++; mj__skip(p);
            if(p->i<p->len&&p->s[p->i]==','){p->i++;continue;}
            if(p->i<p->len&&p->s[p->i]=='}'){p->i++;break;} break; }
        return v; }
    if(c=='['){ mj_val *v=mj__new(MJ_ARR); p->i++; mj__skip(p);
        if(p->i<p->len&&p->s[p->i]==']'){p->i++;return v;}
        while(p->i<p->len){ mj_val *it=mj_parse_val(p);
            v->items=(mj_val**)realloc(v->items,(v->n+1)*sizeof(mj_val*)); v->items[v->n++]=it;
            mj__skip(p);
            if(p->i<p->len&&p->s[p->i]==','){p->i++;continue;}
            if(p->i<p->len&&p->s[p->i]==']'){p->i++;break;} break; }
        return v; }
    if(c=='t'){ p->i+=4; mj_val *v=mj__new(MJ_BOOL); v->b=1; return v; }
    if(c=='f'){ p->i+=5; mj_val *v=mj__new(MJ_BOOL); v->b=0; return v; }
    if(c=='n'){ p->i+=4; return mj__new(MJ_NULL); }
    { char *end; double d=strtod(p->s+p->i,&end); mj_val *v=mj__new(MJ_NUM); v->num=d;
      p->i+=(end-(p->s+p->i)); return v; }
}
static mj_val *mj_get(mj_val *o, const char *k){
    if(!o||o->t!=MJ_OBJ) return NULL;
    for(size_t i=0;i<o->n;i++) if(o->keys[i]&&!strcmp(o->keys[i],k)) return o->items[i];
    return NULL;
}
static void mj_free(mj_val *v){
    if(!v) return;
    if(v->str) free(v->str);
    for(size_t i=0;i<v->n;i++){ if(v->t==MJ_OBJ&&v->keys)free(v->keys[i]); mj_free(v->items[i]); }
    free(v->items); free(v->keys); free(v);
}
static mj_val *mj_parse_file(const char *path){
    FILE *f=fopen(path,"rb"); if(!f) return NULL;
    fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
    if(sz<0){fclose(f);return NULL;}
    char *buf=(char*)malloc(sz+1); size_t rd=fread(buf,1,sz,f); fclose(f); buf[rd]=0;
    mj_p p={buf,0,rd}; mj_val *v=mj_parse_val(&p); free(buf); return v;
}
#endif
