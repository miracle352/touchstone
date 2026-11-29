import json,sys; sys.path.insert(0,__import__('os').path.dirname(__file__))
from tokenizer import UnigramTokenizer
tk=UnigramTokenizer(__import__('os').environ.get('TG_FOUNDATION','/home/claude/foundation')+'/tokenizer.json')
v=json.load(open('/home/claude/telegraphprotocol/telegraph-wasm-baseline/float_runtime/testdata/tokenizer_vectors.json'))['vectors']
bad=[x for x in v if tk.encode(x['text'],x['add_special_tokens'])!=x['ids']]
print('pass',len(v)-len(bad),'/',len(v))
for x in bad[:8]: print(repr(x['text'][:70]), x['ids'][:14], tk.encode(x['text'],x['add_special_tokens'])[:14], repr(tk.normalize(x['text'])[:50]))
