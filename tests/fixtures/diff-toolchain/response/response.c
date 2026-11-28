#ifndef VALUE
#define VALUE -123
#endif
#ifndef ENV_ONLY
#define ENV_ONLY -456
#endif
#ifndef TEXT
#define TEXT "default"
#endif
int response_value = VALUE;
int environment_only = ENV_ONLY;
char response_text[] = TEXT;
int response_probe(void) { return response_value; }

#ifndef TOKEN
#define TOKEN unset
#endif
#define RECORD_STRING_IMPL(x) #x
#define RECORD_STRING(x) RECORD_STRING_IMPL(x)
char token_text[] = RECORD_STRING(TOKEN);
