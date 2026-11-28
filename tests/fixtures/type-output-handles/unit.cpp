struct Record { char tag; int value; };
Record data;
int function(int v) { return data.value + v; }
