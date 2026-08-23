import re
import urllib.parse
import base64
import html
import sqlparse
import esprima
from sqlparse.sql import Comparison
from sqlparse.tokens import Keyword, Literal, DML

class RecursiveDecoder:
    @staticmethod
    def decode_step_by_step(payload):
        steps = [{'type': 'Original', 'result': payload}]
        current = payload
        max_depth = 10
        
        for i in range(max_depth):
            changed = False
            
            # 1. URL Decode
            # Double decode checking
            try:
                unquoted = urllib.parse.unquote(current)
                if unquoted != current:
                    current = unquoted
                    steps.append({'type': 'URL Decode', 'result': current})
                    changed = True
            except Exception:
                pass
                
            # 2. HTML Entity Decode
            try:
                unescaped = html.unescape(current)
                if unescaped != current:
                    current = unescaped
                    steps.append({'type': 'HTML Entity Decode', 'result': current})
                    changed = True
            except Exception:
                pass
                
            # 3. Base64 Decode
            stripped = current.strip()
            # Require length >= 4 and typical b64 charset characters
            if len(stripped) >= 4 and re.match(r'^[A-Za-z0-9+/=]+$', stripped):
                try:
                    padded = stripped + '=' * (-len(stripped) % 4)
                    decoded_bytes = base64.b64decode(padded)
                    decoded_str = decoded_bytes.decode('utf-8', errors='strict')
                    # Ensure it resolves to a readable string (mostly ASCII/printable)
                    if all(32 <= ord(c) < 127 or c in '\r\n\t' for c in decoded_str):
                        current = decoded_str
                        steps.append({'type': 'Base64 Decode', 'result': current})
                        changed = True
                except Exception:
                    pass
                    
            # 4. Hex Decoder (\xNN or 0xNN)
            if '\\x' in current:
                try:
                    def replace_hex(match):
                        return chr(int(match.group(1), 16))
                    replaced = re.sub(r'\\x([0-9a-fA-F]{2})', replace_hex, current)
                    if replaced != current:
                        current = replaced
                        steps.append({'type': 'Hex Decode (\\xNN)', 'result': current})
                        changed = True
                except Exception:
                    pass
            
            if '0x' in current.lower():
                try:
                    # Match patterns like 0x414243
                    def replace_0x(match):
                        hex_val = match.group(1)
                        # Convert even number of characters to bytes
                        if len(hex_val) % 2 != 0:
                            return match.group(0)
                        bytes_val = bytes.fromhex(hex_val)
                        return bytes_val.decode('utf-8', errors='ignore')
                    
                    replaced = re.sub(r'\b0x([0-9a-fA-F]+)\b', replace_0x, current)
                    if replaced != current:
                        current = replaced
                        steps.append({'type': 'Hex Decode (0x...)', 'result': current})
                        changed = True
                except Exception:
                    pass

            # 5. Unicode Escape Decode (\uNNNN)
            if '\\u' in current:
                try:
                    def replace_unicode(match):
                        return chr(int(match.group(1), 16))
                    replaced = re.sub(r'\\u([0-9a-fA-F]{4})', replace_unicode, current)
                    replaced = re.sub(r'\\u\{([0-9a-fA-F]{1,6})\}', replace_unicode, replaced)
                    if replaced != current:
                        current = replaced
                        steps.append({'type': 'Unicode Escape Decode', 'result': current})
                        changed = True
                except Exception:
                    pass

            # 6. Strip SQL Comments (/**/ and line comments)
            if '/**/' in current:
                current = current.replace('/**/', '')
                steps.append({'type': 'Strip SQL Comment (/**/)', 'result': current})
                changed = True
                
            # If line comments are present, strip them
            # E.g. ' OR 1=1 --
            cleaned_comments = re.sub(r'--.*$', '', current)
            cleaned_comments = re.sub(r'#.*$', '', cleaned_comments)
            if cleaned_comments != current:
                current = cleaned_comments.strip()
                steps.append({'type': 'Strip Comments (-- or #)', 'result': current})
                changed = True

            # 7. Resolve String Concatenation
            # SQL/JS concats: 'a' + 'b' or 'a' || 'b'
            concat_patterns = [
                (r"'([^']*)'\s*\+\s*'([^']*)'", r"'\1\2'"),
                (r'"([^"]*)"\s*\+\s*"([^"]*)"', r'"\1\2"'),
                (r"'([^']*)'\s*\|\|\s*'([^']*)'", r"'\1\2'")
            ]
            for pattern, replacement in concat_patterns:
                replaced = re.sub(pattern, replacement, current)
                if replaced != current:
                    current = replaced
                    steps.append({'type': 'Resolve String Concatenation', 'result': current})
                    changed = True
                    break
                    
            if not changed:
                break
                
        return current, steps

class ASTAnalyzer:
    @staticmethod
    def analyze_sql(payload):
        findings = []
        score = 0
        
        try:
            statements = sqlparse.parse(payload)
            if not statements or not any(stmt.tokens for stmt in statements):
                return score, findings
                
            if len(statements) > 1:
                findings.append("Stacked Queries (Multiple SQL statements detected)")
                score += 45
                
            def walk_tokens(token_list):
                nonlocal score
                for token in token_list.tokens:
                    # 1. Comparison Tautologies (e.g. 1=1, 'a'='a')
                    if isinstance(token, Comparison):
                        lhs = str(token.left).strip().strip("'\"")
                        rhs = str(token.right).strip().strip("'\"")
                        op = token.value
                        if '=' in op and lhs == rhs:
                            findings.append(f"SQL Tautology detected in comparison: '{token.value}'")
                            score += 55
                            
                    # 2. Key SQL Operators and Keywords
                    if token.ttype is Keyword:
                        val = token.value.upper()
                        if val == 'UNION':
                            findings.append("UNION keyword detected in query structure")
                            score += 35
                        elif val in ['DROP', 'ALTER', 'TRUNCATE', 'DELETE', 'UPDATE', 'INSERT']:
                            findings.append(f"Destructive SQL/DML keyword '{val}' detected")
                            score += 50
                            
                    if token.ttype is DML:
                        val = token.value.upper()
                        if val == 'SELECT':
                            findings.append("SELECT DML statement detected")
                            score += 20
                            
                    # 3. System properties, database names, delay functions
                    token_str = token.value.lower()
                    if any(x in token_str for x in ['information_schema', 'pg_sleep', 'delay', 'benchmark', 'version()', 'user()', 'database()']):
                        findings.append(f"System table or function reference: '{token.value}'")
                        score += 40
                        
                    if token.is_group:
                        walk_tokens(token)
                        
            for stmt in statements:
                walk_tokens(stmt)
                
        except Exception:
            pass
            
        return min(100, score), findings

    @staticmethod
    def analyze_xss(payload):
        findings = []
        score = 0
        
        # 1. HTML tag matching (looking for malicious script/HTML structures)
        html_tags = re.findall(r'<([a-zA-Z1-6]+)([^>]*)>', payload)
        for tag, attrs in html_tags:
            tag_lower = tag.lower()
            if tag_lower in ['script', 'iframe', 'object', 'embed', 'svg', 'body', 'img', 'html', 'style']:
                findings.append(f"XSS Tag: <{tag_lower}> tag detected in payload")
                score += 40
                
            # Check for event handlers in attributes (onxxxx=)
            event_handlers = re.findall(r'\bon[a-zA-Z]+\s*=', attrs.lower())
            if event_handlers:
                for eh in event_handlers:
                    findings.append(f"XSS Attribute: JS event handler '{eh.strip()}' found")
                    score += 45
                    
            # JavaScript pseudo-protocol
            if 'javascript:' in attrs.lower() or 'data:' in attrs.lower():
                findings.append("XSS Vector: URI scheme 'javascript:' or 'data:' found")
                score += 50
                
        # 2. Extract script content or event values for JS AST parsing
        js_snippets = []
        script_contents = re.findall(r'<script[^>]*>(.*?)</script>', payload, re.DOTALL | re.IGNORECASE)
        if script_contents:
            js_snippets.extend(script_contents)
        else:
            js_snippets.append(payload)
            
        # Add values inside event handler quotes
        event_vals = re.findall(r'\bon[a-zA-Z]+\s*=\s*["\']([^"\']+)["\']', payload, re.IGNORECASE)
        js_snippets.extend(event_vals)
        
        for code in js_snippets:
            if not code.strip():
                continue
            try:
                ast = esprima.parseScript(code)
                ast_dict = ast.toDict()
                
                # Recursive AST dictionary traveler
                def walk_ast(node):
                    nonlocal score
                    if not isinstance(node, dict):
                        return
                        
                    # Function Call Detections (alert, eval, prompt, etc.)
                    if node.get('type') == 'CallExpression':
                        callee = node.get('callee', {})
                        callee_name = ""
                        if callee.get('type') == 'Identifier':
                            callee_name = callee.get('name', '')
                        elif callee.get('type') == 'MemberExpression':
                            prop = callee.get('property', {})
                            if prop.get('type') == 'Identifier':
                                callee_name = prop.get('name', '')
                                
                        if callee_name.lower() in ['alert', 'eval', 'prompt', 'confirm', 'settimeout', 'setinterval', 'function', 'write']:
                            findings.append(f"XSS AST: Call to sensitive JS function '{callee_name}()'")
                            score += 50
                            
                    # Member Expressions (document.cookie, location.href, etc.)
                    elif node.get('type') == 'MemberExpression':
                        obj = node.get('object', {})
                        prop = node.get('property', {})
                        obj_name = obj.get('name', '') if obj.get('type') == 'Identifier' else ''
                        prop_name = prop.get('name', '') if prop.get('type') == 'Identifier' else ''
                        full_prop = f"{obj_name}.{prop_name}".lower()
                        
                        if any(x in full_prop for x in ['document.cookie', 'window.location', 'location.href', 'localstorage', 'sessionstorage']):
                            findings.append(f"XSS AST: Reference to sensitive JS property '{obj_name}.{prop_name}'")
                            score += 45
                            
                    for k, v in node.items():
                        if isinstance(v, dict):
                            walk_ast(v)
                        elif isinstance(v, list):
                            for item in v:
                                walk_ast(item)
                                
                walk_ast(ast_dict)
                
            except Exception:
                pass
                
        return min(100, score), findings

    @staticmethod
    def analyze_command(payload):
        findings = []
        score = 0
        
        # Operators for command chaining/piping
        operators = re.findall(r'(\&\&|\|\||;|\||`|\$\()', payload)
        if operators:
            findings.append(f"Cmd Injection Vector: Operators '{', '.join(set(operators))}' detected")
            score += 35
            
        # Common shell command keywords
        commands = [
            'whoami', 'id', 'uname', 'hostname', 'ping', 'curl', 'wget', 
            'cat', 'ls', 'dir', 'netstat', 'ipconfig', 'ifconfig', 'sh', 'bash', 
            'cmd', 'powershell', 'python', 'perl', 'nc', 'netcat', 'ncat'
        ]
        words = re.findall(r'\b[a-zA-Z_-]+\b', payload)
        matched_cmds = [w for w in words if w.lower() in commands]
        if matched_cmds:
            findings.append(f"Cmd Injection Vector: Dangerous system command '{', '.join(set(matched_cmds))}' detected")
            score += 40
            
        # Target sensitive files
        sensitive_paths = [
            '/etc/passwd', '/etc/shadow', '/etc/hosts', 'c:\\windows\\system32', 
            'cmd.exe', '/bin/sh', '/bin/bash', 'boot.ini', 'win.ini'
        ]
        for path in sensitive_paths:
            if path in payload.lower().replace('/', '\\'):
                findings.append(f"Cmd Injection Vector: Access to system file/path '{path}'")
                score += 45
                
        return min(100, score), findings

class ThreatDetector:
    @staticmethod
    def inspect(payload):
        # 1. Recursive De-obfuscation
        decoded_payload, steps = RecursiveDecoder.decode_step_by_step(payload)
        
        # 2. AST Analysis
        sqli_score, sqli_findings = ASTAnalyzer.analyze_sql(decoded_payload)
        xss_score, xss_findings = ASTAnalyzer.analyze_xss(decoded_payload)
        cmd_score, cmd_findings = ASTAnalyzer.analyze_command(decoded_payload)
        
        # Find maximum risk score and classify attack type
        scores = {
            'SQL Injection': (sqli_score, sqli_findings),
            'XSS': (xss_score, xss_findings),
            'Command Injection': (cmd_score, cmd_findings)
        }
        
        max_score = 0
        attack_type = 'None'
        findings = []
        
        for k, (score, find) in scores.items():
            if score > max_score:
                max_score = score
                attack_type = k
                findings = find
                
        # If there are no positive detection findings, but score is somehow non-zero, let's keep it safe
        if max_score == 0:
            attack_type = 'None'
            findings = []
            
        # Map score to risk levels
        if max_score < 20:
            risk_level = 'Low'
            action_taken = 'Allowed'
        elif max_score < 50:
            risk_level = 'Medium'
            action_taken = 'Allowed'
        elif max_score < 75:
            risk_level = 'High'
            action_taken = 'Allowed'  # Slide says: Low/Medium (Log & monitor), High (Alert admin), Critical (Block request)
        else:
            risk_level = 'Critical'
            action_taken = 'Blocked'
            
        return {
            'original_payload': payload,
            'decoded_payload': decoded_payload,
            'deobfuscation_steps': steps,
            'attack_type': attack_type,
            'risk_score': max_score,
            'risk_level': risk_level,
            'action_taken': action_taken,
            'findings': findings
        }
