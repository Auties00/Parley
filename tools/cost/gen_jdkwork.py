"""Writes the bulk-call section of JdkWork.java and the exact-owner table of CountingLoader.java (the cost check's
counted JDK bulk methods). Usage, from the project directory: python tools/cost/gen_jdkwork.py ."""
import re, sys
from pathlib import Path

ROOT = Path(sys.argv[1])
DESC = {'byte': 'B', 'char': 'C', 'short': 'S', 'int': 'I', 'long': 'J', 'float': 'F', 'double': 'D', 'boolean': 'Z',
        'void': 'V', 'Object': 'Ljava/lang/Object;', 'String': 'Ljava/lang/String;',
        'CharSequence': 'Ljava/lang/CharSequence;', 'Comparator': 'Ljava/util/Comparator;', 'List': 'Ljava/util/List;',
        'ByteBuffer': 'Ljava/nio/ByteBuffer;', 'Charset': 'Ljava/nio/charset/Charset;', 'Locale': 'Ljava/util/Locale;',
        'StringBuilder': 'Ljava/lang/StringBuilder;', 'Pattern': 'Ljava/util/regex/Pattern;',
        'Matcher': 'Ljava/util/regex/Matcher;', 'MessageDigest': 'Ljava/security/MessageDigest;',
        'Mac': 'Ljavax/crypto/Mac;', 'Cipher': 'Ljavax/crypto/Cipher;'}
JAVA = {'Comparator': 'java.util.Comparator', 'List': 'java.util.List', 'ByteBuffer': 'java.nio.ByteBuffer',
        'Charset': 'java.nio.charset.Charset', 'Locale': 'java.util.Locale', 'Pattern': 'java.util.regex.Pattern',
        'Matcher': 'java.util.regex.Matcher', 'MessageDigest': 'java.security.MessageDigest', 'Mac': 'javax.crypto.Mac',
        'Cipher': 'javax.crypto.Cipher'}


def d(t):
    if t.endswith('[]'):
        return '[' + d(t[:-2])
    return DESC[t]


def j(t):
    if t.endswith('[]'):
        return j(t[:-2]) + '[]'
    return JAVA.get(t, t)


entries = []  # owner, static, name, ret, params, weight, receiver java type


def add(owner, static, name, ret, params, weight, receiver=None):
    entries.append((owner, static, name, ret, params, weight, receiver))


PRIMS = ['byte', 'char', 'short', 'int', 'long', 'float', 'double', 'boolean', 'Object']
for t in PRIMS:
    a = t + '[]'
    add('java/util/Arrays', True, 'fill', 'void', [(a, 'a'), (t, 'v')], 'len(a)')
    add('java/util/Arrays', True, 'fill', 'void', [(a, 'a'), ('int', 'from'), ('int', 'to'), (t, 'v')], 'span(from, to)')
    add('java/util/Arrays', True, 'equals', 'boolean', [(a, 'a'), (a, 'b')], 'Math.min(len(a), len(b))')
    add('java/util/Arrays', True, 'equals', 'boolean', [(a, 'a'), ('int', 'af'), ('int', 'at'), (a, 'b'), ('int', 'bf'),
                                                        ('int', 'bt')], 'Math.min(span(af, at), span(bf, bt))')
    add('java/util/Arrays', True, 'hashCode', 'int', [(a, 'a')], 'len(a)')
    if t != 'boolean':
        add('java/util/Arrays', True, 'mismatch', 'int', [(a, 'a'), (a, 'b')], 'Math.min(len(a), len(b))')
        add('java/util/Arrays', True, 'mismatch', 'int', [(a, 'a'), ('int', 'af'), ('int', 'at'), (a, 'b'),
                                                          ('int', 'bf'), ('int', 'bt')],
            'Math.min(span(af, at), span(bf, bt))')
    if t not in ('boolean',):
        add('java/util/Arrays', True, 'sort', 'void', [(a, 'a')], 'sorted(len(a))')
        add('java/util/Arrays', True, 'sort', 'void', [(a, 'a'), ('int', 'from'), ('int', 'to')], 'sorted(span(from, to))')
    add('java/util/Arrays', True, 'copyOf', a, [(a, 'a'), ('int', 'n')], 'Math.max(0, Math.min(len(a), n))')
    add('java/util/Arrays', True, 'copyOfRange', a, [(a, 'a'), ('int', 'from'), ('int', 'to')], 'span(from, to)')
add('java/util/Arrays', True, 'sort', 'void', [('Object[]', 'a'), ('Comparator', 'c')], 'sorted(len(a))')
add('java/util/Arrays', True, 'sort', 'void', [('Object[]', 'a'), ('int', 'from'), ('int', 'to'), ('Comparator', 'c')],
    'sorted(span(from, to))')
add('java/util/Collections', True, 'sort', 'void', [('List', 'l')], 'sorted(l.size())')
add('java/util/Collections', True, 'sort', 'void', [('List', 'l'), ('Comparator', 'c')], 'sorted(l.size())')
for owner in ('java/util/List', 'java/util/ArrayList', 'java/util/LinkedList'):
    add(owner, False, 'sort', 'void', [('Comparator', 'c')], 'sorted(((java.util.List<?>) r).size())', 'Object')
# String
S = 'java/lang/String'
add(S, False, 'equals', 'boolean', [('Object', 'o')], 'o instanceof String s ? Math.min(r.length(), s.length()) : 0', 'String')
add(S, False, 'equalsIgnoreCase', 'boolean', [('String', 'o')], 'o == null ? 0 : Math.min(r.length(), o.length())', 'String')
add(S, False, 'contentEquals', 'boolean', [('CharSequence', 'o')], 'o == null ? 0 : Math.min(r.length(), o.length())', 'String')
add(S, False, 'compareTo', 'int', [('String', 'o')], 'Math.min(r.length(), o.length())', 'String')
add(S, False, 'regionMatches', 'boolean', [('int', 'to'), ('String', 'o'), ('int', 'oo'), ('int', 'n')], 'Math.max(0, n)', 'String')
add(S, False, 'regionMatches', 'boolean', [('boolean', 'ic'), ('int', 'to'), ('String', 'o'), ('int', 'oo'), ('int', 'n')],
    'Math.max(0, n)', 'String')
add(S, False, 'startsWith', 'boolean', [('String', 'p')], 'p.length()', 'String')
add(S, False, 'startsWith', 'boolean', [('String', 'p'), ('int', 'at')], 'p.length()', 'String')
add(S, False, 'endsWith', 'boolean', [('String', 'p')], 'p.length()', 'String')
for name in ('toLowerCase', 'toUpperCase', 'trim', 'strip', 'stripLeading', 'stripTrailing', 'toCharArray', 'getBytes',
             'isBlank', 'intern'):
    ret = {'toCharArray': 'char[]', 'getBytes': 'byte[]', 'isBlank': 'boolean'}.get(name, 'String')
    add(S, False, name, ret, [], 'r.length()', 'String')
add(S, False, 'toLowerCase', 'String', [('Locale', 'l')], 'r.length()', 'String')
add(S, False, 'toUpperCase', 'String', [('Locale', 'l')], 'r.length()', 'String')
add(S, False, 'getBytes', 'byte[]', [('Charset', 'c')], 'r.length()', 'String')
add(S, False, 'getBytes', 'byte[]', [('String', 'c')], 'r.length()', 'String')
add(S, False, 'substring', 'String', [('int', 'b')], 'Math.max(0, r.length() - b)', 'String')
add(S, False, 'substring', 'String', [('int', 'b'), ('int', 'e')], 'span(b, e)', 'String')
add(S, False, 'concat', 'String', [('String', 'o')], 'r.length() + o.length()', 'String')
add(S, False, 'repeat', 'String', [('int', 'n')], '(long) r.length() * Math.max(0, n)', 'String')
# StringBuilder
B = 'java/lang/StringBuilder'
add(B, False, 'append', 'StringBuilder', [('String', 's')], 's == null ? 4 : s.length()', 'StringBuilder')
add(B, False, 'append', 'StringBuilder', [('CharSequence', 's')], 's == null ? 4 : s.length()', 'StringBuilder')
add(B, False, 'append', 'StringBuilder', [('CharSequence', 's'), ('int', 'b'), ('int', 'e')], 'span(b, e)', 'StringBuilder')
add(B, False, 'append', 'StringBuilder', [('char[]', 's')], 'len(s)', 'StringBuilder')
add(B, False, 'toString', 'String', [], 'r.length()', 'StringBuilder')
add(B, False, 'reverse', 'StringBuilder', [], 'r.length()', 'StringBuilder')
add(B, False, 'substring', 'String', [('int', 'b')], 'Math.max(0, r.length() - b)', 'StringBuilder')
add(B, False, 'substring', 'String', [('int', 'b'), ('int', 'e')], 'span(b, e)', 'StringBuilder')
# ByteBuffer
N = 'java/nio/ByteBuffer'
add(N, False, 'get', 'ByteBuffer', [('byte[]', 'a')], 'len(a)', 'ByteBuffer')
add(N, False, 'get', 'ByteBuffer', [('byte[]', 'a'), ('int', 'o'), ('int', 'n')], 'Math.max(0, n)', 'ByteBuffer')
add(N, False, 'get', 'ByteBuffer', [('int', 'i'), ('byte[]', 'a')], 'len(a)', 'ByteBuffer')
add(N, False, 'get', 'ByteBuffer', [('int', 'i'), ('byte[]', 'a'), ('int', 'o'), ('int', 'n')], 'Math.max(0, n)', 'ByteBuffer')
add(N, False, 'put', 'ByteBuffer', [('byte[]', 'a')], 'len(a)', 'ByteBuffer')
add(N, False, 'put', 'ByteBuffer', [('byte[]', 'a'), ('int', 'o'), ('int', 'n')], 'Math.max(0, n)', 'ByteBuffer')
add(N, False, 'put', 'ByteBuffer', [('ByteBuffer', 's')], 's.remaining()', 'ByteBuffer')
add(N, False, 'put', 'ByteBuffer', [('int', 'i'), ('byte[]', 'a')], 'len(a)', 'ByteBuffer')
add(N, False, 'put', 'ByteBuffer', [('int', 'i'), ('byte[]', 'a'), ('int', 'o'), ('int', 'n')], 'Math.max(0, n)', 'ByteBuffer')
add(N, False, 'put', 'ByteBuffer', [('int', 'i'), ('ByteBuffer', 's'), ('int', 'o'), ('int', 'n')], 'Math.max(0, n)', 'ByteBuffer')
add(N, False, 'equals', 'boolean', [('Object', 'o')], 'o instanceof java.nio.ByteBuffer b ? Math.min(r.remaining(), b.remaining()) : 0', 'ByteBuffer')
add(N, False, 'compareTo', 'int', [('ByteBuffer', 'o')], 'Math.min(r.remaining(), o.remaining())', 'ByteBuffer')
add(N, False, 'mismatch', 'int', [('ByteBuffer', 'o')], 'Math.min(r.remaining(), o.remaining())', 'ByteBuffer')
add(N, False, 'hashCode', 'int', [], 'r.remaining()', 'ByteBuffer')
# digests, MACs and ciphers
for owner, rt in (('java/security/MessageDigest', 'MessageDigest'), ('javax/crypto/Mac', 'Mac')):
    add(owner, False, 'update', 'void', [('byte[]', 'a')], 'len(a)', rt)
    add(owner, False, 'update', 'void', [('byte[]', 'a'), ('int', 'o'), ('int', 'n')], 'Math.max(0, n)', rt)
    add(owner, False, 'update', 'void', [('ByteBuffer', 's')], 's.remaining()', rt)
add('java/security/MessageDigest', False, 'digest', 'byte[]', [('byte[]', 'a')], 'len(a)', 'MessageDigest')
add('javax/crypto/Mac', False, 'doFinal', 'byte[]', [('byte[]', 'a')], 'len(a)', 'Mac')
C = 'javax/crypto/Cipher'
add(C, False, 'update', 'byte[]', [('byte[]', 'a')], 'len(a)', 'Cipher')
add(C, False, 'update', 'byte[]', [('byte[]', 'a'), ('int', 'o'), ('int', 'n')], 'Math.max(0, n)', 'Cipher')
add(C, False, 'update', 'int', [('byte[]', 'a'), ('int', 'o'), ('int', 'n'), ('byte[]', 'out')], 'Math.max(0, n)', 'Cipher')
add(C, False, 'update', 'int', [('byte[]', 'a'), ('int', 'o'), ('int', 'n'), ('byte[]', 'out'), ('int', 'oo')], 'Math.max(0, n)', 'Cipher')
add(C, False, 'update', 'int', [('ByteBuffer', 's'), ('ByteBuffer', 'out')], 's.remaining()', 'Cipher')
add(C, False, 'doFinal', 'byte[]', [('byte[]', 'a')], 'len(a)', 'Cipher')
add(C, False, 'doFinal', 'byte[]', [('byte[]', 'a'), ('int', 'o'), ('int', 'n')], 'Math.max(0, n)', 'Cipher')
add(C, False, 'doFinal', 'int', [('byte[]', 'a'), ('int', 'o'), ('int', 'n'), ('byte[]', 'out')], 'Math.max(0, n)', 'Cipher')
add(C, False, 'doFinal', 'int', [('byte[]', 'a'), ('int', 'o'), ('int', 'n'), ('byte[]', 'out'), ('int', 'oo')], 'Math.max(0, n)', 'Cipher')
add(C, False, 'doFinal', 'int', [('ByteBuffer', 's'), ('ByteBuffer', 'out')], 's.remaining()', 'Cipher')
add(C, False, 'updateAAD', 'void', [('byte[]', 'a')], 'len(a)', 'Cipher')
add(C, False, 'updateAAD', 'void', [('byte[]', 'a'), ('int', 'o'), ('int', 'n')], 'Math.max(0, n)', 'Cipher')
add(C, False, 'updateAAD', 'void', [('ByteBuffer', 's')], 's.remaining()', 'Cipher')
# regular expressions
P = 'java/util/regex/Pattern'
add(P, True, 'compile', 'Pattern', [('String', 'p')], 'p.length()')
add(P, True, 'compile', 'Pattern', [('String', 'p'), ('int', 'f')], 'p.length()')
add(P, True, 'matches', 'boolean', [('String', 'p'), ('CharSequence', 's')], 'p.length() + s.length()')
add(P, False, 'split', 'String[]', [('CharSequence', 's')], 's.length()', 'Object')
add(P, False, 'split', 'String[]', [('CharSequence', 's'), ('int', 'l')], 's.length()', 'Object')
M = 'java/util/regex/Matcher'
for name, ret in (('matches', 'boolean'), ('lookingAt', 'boolean')):
    add(M, False, name, ret, [], '((java.util.regex.Matcher) r).regionEnd() - ((java.util.regex.Matcher) r).regionStart()', 'Object')
add(M, False, 'replaceAll', 'String', [('String', 's')],
    '((java.util.regex.Matcher) r).regionEnd() - ((java.util.regex.Matcher) r).regionStart()', 'Object')

methods, table = [], []
for index, (owner, static, name, ret, params, weight, receiver) in enumerate(entries):
    desc = '(' + ''.join(d(t) for t, _ in params) + ')' + d(ret)
    helper = 'bulk%d_%s' % (index, name)
    args = ([(receiver, 'r')] if not static else []) + params
    signature = ', '.join('%s %s' % (j(t), n) for t, n in args) + (', ' if args else '') + 'int id'
    call_args = ', '.join(n for _, n in params)
    owner_java = owner.replace('/', '.')
    if static:
        call = '%s.%s(%s)' % (owner_java, name, call_args)
    elif receiver == 'Object':
        call = '((%s) r).%s(%s)' % (owner_java, name, call_args)
    else:
        call = 'r.%s(%s)' % (name, call_args)
    if owner_java in ('java.util.List', 'java.util.ArrayList', 'java.util.LinkedList', 'java.util.Collections') or \
            (owner_java == 'java.util.Arrays' and 'Object' in ' '.join(t for t, _ in params)):
        cast = '@SuppressWarnings({"unchecked", "rawtypes"})\n    '
        if owner_java != 'java.util.Arrays':
            call = call.replace('((%s) r)' % owner_java, '((%s) r)' % owner_java)
    else:
        cast = ''
    body = ('WorkCounter.bulk(id, %s);\n        ' % weight) + ('' if ret == 'void' else 'return ') + call + ';'
    if owner_java == 'java.util.Arrays' and ret == 'Object[]':
        body = body.replace('return ', 'return (Object[]) ')
    if name == 'sort' and owner_java in ('java.util.Arrays',) and ('Comparator', 'c') in params:
        cast = '@SuppressWarnings({"unchecked", "rawtypes"})\n    '
        body = body.replace('java.util.Arrays.sort(a', 'java.util.Arrays.sort((Object[]) a').replace(', c)', ', (java.util.Comparator) c)')
    if owner_java == 'java.util.Collections':
        body = body.replace('java.util.Collections.sort(l', 'java.util.Collections.sort((java.util.List) l').replace(', c)', ', (java.util.Comparator) c)')
    if receiver == 'Object' and name == 'sort':
        body = body.replace('((%s) r).sort(c)' % owner_java, '((java.util.List) r).sort((java.util.Comparator) c)')
        cast = '@SuppressWarnings({"unchecked", "rawtypes"})\n    '
    throws = ' throws Exception' if owner_java in ('javax.crypto.Mac', 'javax.crypto.Cipher', 'java.security.MessageDigest') or (name == 'getBytes' and ('String', 'c') in params) else ''
    methods.append('    %spublic static %s %s(%s)%s {\n        %s\n    }\n' % (cast, j(ret), helper, signature, throws, body))
    table.append('            Map.entry("%s %s %s", "%s")' % (owner, name, desc, helper))

marker_start = '    // bulk calls: generated by tools/cost/gen_jdkwork.py (begin)\n'
marker_end = '    // bulk calls: generated by tools/cost/gen_jdkwork.py (end)\n'
section = marker_start + '\n'.join(methods) + marker_end
path = ROOT / 'src/test/java/com/github/auties00/parley/harness/cost/JdkWork.java'
text = path.read_text(encoding='utf-8')
if marker_start in text:
    text = text[:text.index(marker_start)] + section + text[text.index(marker_end) + len(marker_end):]
else:
    text = text[:text.rstrip().rindex('}')] + '\n' + section + '}\n'
path.write_text(text, encoding='utf-8', newline='\n')
path = ROOT / 'src/test/java/com/github/auties00/parley/harness/cost/CountingLoader.java'
text = path.read_text(encoding='utf-8')
start = '    // exact-owner calls: generated by tools/cost/gen_jdkwork.py (begin)\n'
end = '    // exact-owner calls: generated by tools/cost/gen_jdkwork.py (end)\n'
block = (start + '    /// The counted call of [JdkWork] that replaces each call of a JDK bulk method, by owner, name and descriptor.\n'
         '    private static final Map<String, String> JDK_EXACT = Map.ofEntries(\n' + ',\n'.join(table) + ');\n' + end)
if start in text:
    text = text[:text.index(start)] + block + text[text.index(end) + len(end):]
else:
    anchor = '    /// Whether a JDK type, by internal name, is a `java.util.Collection` or a `java.util.Map`.\n'
    text = text.replace(anchor, block + '\n' + anchor)
path.write_text(text, encoding='utf-8', newline='\n')
print(len(entries), 'bulk calls')
