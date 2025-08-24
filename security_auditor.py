#!/usr/bin/env python3
"""
AI Code Security Auditor
Combines AST parsing, pattern matching, and LLM analysis to detect security vulnerabilities
"""

import os
import ast
import re
import json
import hashlib
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any, Set
from pathlib import Path
import numpy as np
from dataclasses import dataclass, asdict
import warnings
warnings.filterwarnings('ignore')

# Core libraries
try:
    import openai
    from anthropic import Anthropic
    from dotenv import load_dotenv
    import faiss
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.syntax import Syntax
    import tiktoken
    import yaml
except ImportError as e:
    print(f"Missing required library: {e}")
    print("Please run: pip install -r requirements.txt")
    exit(1)

# Load environment variables
load_dotenv()
console = Console()


@dataclass
class SecurityVulnerability:
    """Represents a detected security vulnerability"""
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    category: str
    file_path: str
    line_number: int
    code_snippet: str
    description: str
    recommendation: str
    confidence: float
    cwe_id: Optional[str] = None
    

@dataclass
class CodeContext:
    """Represents code context for analysis"""
    file_path: str
    content: str
    ast_tree: Optional[ast.AST] = None
    imports: List[str] = None
    functions: List[Dict] = None
    classes: List[Dict] = None
    

class SecurityPatternMatcher:
    """Detects known security patterns using regex and AST"""
    
    def __init__(self):
        self.patterns = self._load_security_patterns()
        
    def _load_security_patterns(self) -> Dict:
        """Load security vulnerability patterns"""
        return {
            'hardcoded_secrets': {
                'patterns': [
                    r'(?i)(api[_-]?key|api[_-]?secret|access[_-]?key)\s*=\s*["\'][^"\']+["\']',
                    r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']+["\']',
                    r'(?i)aws_access_key_id\s*=\s*["\'][A-Z0-9]{20}["\']',
                    r'(?i)aws_secret_access_key\s*=\s*["\'][A-Za-z0-9/+=]{40}["\']',
                    r'(?i)github[_-]?token\s*=\s*["\']gh[ps]_[a-zA-Z0-9]{36}["\']',
                    r'(?i)bearer\s+[a-zA-Z0-9\-._~+/]+={0,2}',
                    r'mongodb://[^:]+:[^@]+@[^/]+',
                    r'postgres://[^:]+:[^@]+@[^/]+',
                ],
                'severity': 'CRITICAL',
                'category': 'Hardcoded Secrets',
                'cwe_id': 'CWE-798'
            },
            'sql_injection': {
                'patterns': [
                    r'(?i)(execute|query)\s*\(\s*["\'].*%[s\d].*["\'].*%',
                    r'(?i)(execute|query)\s*\(\s*[^"\']*\+[^"\']*\)',
                    r'(?i)f["\'].*SELECT.*WHERE.*{.*}.*["\']',
                    r'(?i)["\'].*SELECT.*WHERE.*["\'].*\+.*',
                    r'(?i)cursor\.execute\([^,)]*\+[^,)]*\)',
                ],
                'severity': 'HIGH',
                'category': 'SQL Injection',
                'cwe_id': 'CWE-89'
            },
            'command_injection': {
                'patterns': [
                    r'(?i)os\.system\s*\([^)]*\+[^)]*\)',
                    r'(?i)subprocess\.(call|run|Popen)\s*\([^,)]*\+[^,)]*',
                    r'(?i)eval\s*\([^)]*input[^)]*\)',
                    r'(?i)exec\s*\([^)]*input[^)]*\)',
                    r'(?i)shell\s*=\s*True.*\+',
                ],
                'severity': 'CRITICAL',
                'category': 'Command Injection',
                'cwe_id': 'CWE-78'
            },
            'path_traversal': {
                'patterns': [
                    r'(?i)open\s*\([^)]*\.\.[/\\][^)]*\)',
                    r'(?i)open\s*\([^)]*\+[^)]*\)',
                    r'(?i)os\.path\.join\s*\([^)]*\.\.[^)]*\)',
                    r'(?i)Path\s*\([^)]*\+[^)]*\)',
                ],
                'severity': 'HIGH',
                'category': 'Path Traversal',
                'cwe_id': 'CWE-22'
            },
            'weak_crypto': {
                'patterns': [
                    r'(?i)md5\s*\(',
                    r'(?i)sha1\s*\(',
                    r'(?i)DES\s*\(',
                    r'(?i)ECB\s*mode',
                    r'(?i)Random\s*\(\s*\)',
                ],
                'severity': 'MEDIUM',
                'category': 'Weak Cryptography',
                'cwe_id': 'CWE-327'
            },
            'insecure_deserialization': {
                'patterns': [
                    r'(?i)pickle\.loads?\s*\(',
                    r'(?i)yaml\.load\s*\([^,)]*\)',
                    r'(?i)eval\s*\(',
                    r'(?i)__import__\s*\(',
                ],
                'severity': 'HIGH',
                'category': 'Insecure Deserialization',
                'cwe_id': 'CWE-502'
            }
        }
    
    def scan_code(self, code: str, file_path: str) -> List[SecurityVulnerability]:
        """Scan code for security patterns"""
        vulnerabilities = []
        lines = code.split('\n')
        
        for vuln_type, config in self.patterns.items():
            for pattern in config['patterns']:
                for i, line in enumerate(lines):
                    if re.search(pattern, line):
                        # Get context (3 lines before and after)
                        start = max(0, i - 3)
                        end = min(len(lines), i + 4)
                        context_lines = lines[start:end]
                        code_snippet = '\n'.join(context_lines)
                        
                        vuln = SecurityVulnerability(
                            severity=config['severity'],
                            category=config['category'],
                            file_path=file_path,
                            line_number=i + 1,
                            code_snippet=code_snippet,
                            description=f"{config['category']} vulnerability detected",
                            recommendation=self._get_recommendation(vuln_type),
                            confidence=0.85,
                            cwe_id=config.get('cwe_id')
                        )
                        vulnerabilities.append(vuln)
                        
        return vulnerabilities
    
    def _get_recommendation(self, vuln_type: str) -> str:
        """Get remediation recommendation for vulnerability type"""
        recommendations = {
            'hardcoded_secrets': "Use environment variables or secure key management systems (e.g., AWS Secrets Manager, HashiCorp Vault)",
            'sql_injection': "Use parameterized queries or prepared statements instead of string concatenation",
            'command_injection': "Validate and sanitize all user inputs, use subprocess with list arguments instead of shell=True",
            'path_traversal': "Validate file paths, use os.path.abspath() and check if path is within allowed directory",
            'weak_crypto': "Use strong cryptographic algorithms (e.g., SHA-256, AES-256, bcrypt for passwords)",
            'insecure_deserialization': "Use safe deserialization methods or validate data before deserializing"
        }
        return recommendations.get(vuln_type, "Review and fix the security vulnerability")


class ASTSecurityAnalyzer:
    """Analyzes code structure using AST for deeper security insights"""
    
    def analyze_python_ast(self, code: str, file_path: str) -> Tuple[List[SecurityVulnerability], CodeContext]:
        """Analyze Python code using AST"""
        vulnerabilities = []
        context = CodeContext(file_path=file_path, content=code)
        
        try:
            tree = ast.parse(code)
            context.ast_tree = tree
            
            # Extract code structure
            context.imports = self._extract_imports(tree)
            context.functions = self._extract_functions(tree)
            context.classes = self._extract_classes(tree)
            
            # Security-specific AST analysis
            vulnerabilities.extend(self._check_dangerous_imports(tree, file_path))
            vulnerabilities.extend(self._check_eval_exec(tree, file_path, code))
            vulnerabilities.extend(self._check_assert_usage(tree, file_path, code))
            vulnerabilities.extend(self._check_try_except_pass(tree, file_path, code))
            
        except SyntaxError as e:
            console.print(f"[yellow]Syntax error in {file_path}: {e}[/yellow]")
            
        return vulnerabilities, context
    
    def _extract_imports(self, tree: ast.AST) -> List[str]:
        """Extract all imports from AST"""
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ''
                for alias in node.names:
                    imports.append(f"{module}.{alias.name}")
        return imports
    
    def _extract_functions(self, tree: ast.AST) -> List[Dict]:
        """Extract function definitions"""
        functions = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                functions.append({
                    'name': node.name,
                    'line': node.lineno,
                    'args': [arg.arg for arg in node.args.args]
                })
        return functions
    
    def _extract_classes(self, tree: ast.AST) -> List[Dict]:
        """Extract class definitions"""
        classes = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                classes.append({
                    'name': node.name,
                    'line': node.lineno,
                    'bases': [base.id for base in node.bases if isinstance(base, ast.Name)]
                })
        return classes
    
    def _check_dangerous_imports(self, tree: ast.AST, file_path: str) -> List[SecurityVulnerability]:
        """Check for dangerous imports"""
        dangerous_imports = {
            'pickle': ('HIGH', 'CWE-502', 'Pickle can execute arbitrary code during deserialization'),
            'subprocess': ('MEDIUM', 'CWE-78', 'Subprocess can lead to command injection if not used carefully'),
            'eval': ('HIGH', 'CWE-95', 'Eval executes arbitrary code'),
            'exec': ('HIGH', 'CWE-95', 'Exec executes arbitrary code'),
            '__import__': ('HIGH', 'CWE-95', 'Dynamic imports can be dangerous'),
        }
        
        vulnerabilities = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names if isinstance(node, ast.Import) else [node]:
                    module_name = alias.name if isinstance(node, ast.Import) else node.module
                    if module_name in dangerous_imports:
                        severity, cwe, desc = dangerous_imports[module_name]
                        vuln = SecurityVulnerability(
                            severity=severity,
                            category='Dangerous Import',
                            file_path=file_path,
                            line_number=node.lineno,
                            code_snippet=f"Import of {module_name}",
                            description=desc,
                            recommendation=f"Carefully review usage of {module_name} module",
                            confidence=0.9,
                            cwe_id=cwe
                        )
                        vulnerabilities.append(vuln)
                        
        return vulnerabilities
    
    def _check_eval_exec(self, tree: ast.AST, file_path: str, code: str) -> List[SecurityVulnerability]:
        """Check for eval/exec usage"""
        vulnerabilities = []
        lines = code.split('\n')
        
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in ['eval', 'exec']:
                    # Check if user input is involved
                    user_input_involved = self._check_user_input_in_call(node)
                    
                    severity = 'CRITICAL' if user_input_involved else 'HIGH'
                    vuln = SecurityVulnerability(
                        severity=severity,
                        category='Code Execution',
                        file_path=file_path,
                        line_number=node.lineno,
                        code_snippet=lines[node.lineno - 1] if node.lineno <= len(lines) else '',
                        description=f"Use of {node.func.id}() {'with potential user input' if user_input_involved else ''}",
                        recommendation="Avoid eval/exec, use ast.literal_eval for safe evaluation",
                        confidence=0.95,
                        cwe_id='CWE-95'
                    )
                    vulnerabilities.append(vuln)
                    
        return vulnerabilities
    
    def _check_assert_usage(self, tree: ast.AST, file_path: str, code: str) -> List[SecurityVulnerability]:
        """Check for assert statements (can be disabled in production)"""
        vulnerabilities = []
        lines = code.split('\n')
        
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                vuln = SecurityVulnerability(
                    severity='LOW',
                    category='Security Check',
                    file_path=file_path,
                    line_number=node.lineno,
                    code_snippet=lines[node.lineno - 1] if node.lineno <= len(lines) else '',
                    description="Assert statements can be disabled with -O flag",
                    recommendation="Use explicit validation instead of assert for security checks",
                    confidence=0.8,
                    cwe_id='CWE-617'
                )
                vulnerabilities.append(vuln)
                
        return vulnerabilities
    
    def _check_try_except_pass(self, tree: ast.AST, file_path: str, code: str) -> List[SecurityVulnerability]:
        """Check for try-except blocks that suppress all exceptions"""
        vulnerabilities = []
        lines = code.split('\n')
        
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler):
                # Check if catching all exceptions
                if node.type is None or (isinstance(node.type, ast.Name) and node.type.id == 'Exception'):
                    # Check if body is just 'pass'
                    if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                        vuln = SecurityVulnerability(
                            severity='MEDIUM',
                            category='Error Handling',
                            file_path=file_path,
                            line_number=node.lineno,
                            code_snippet=self._get_node_context(node, lines),
                            description="Suppressing all exceptions can hide security issues",
                            recommendation="Log exceptions and handle specific exception types",
                            confidence=0.85,
                            cwe_id='CWE-391'
                        )
                        vulnerabilities.append(vuln)
                        
        return vulnerabilities
    
    def _check_user_input_in_call(self, node: ast.Call) -> bool:
        """Check if a call involves user input"""
        user_input_functions = {'input', 'raw_input', 'request.get', 'request.post'}
        
        for arg in node.args:
            if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name):
                if arg.func.id in user_input_functions:
                    return True
            elif isinstance(arg, ast.Name):
                # Simple heuristic: variable names suggesting user input
                if any(term in arg.id.lower() for term in ['user', 'input', 'data', 'request']):
                    return True
                    
        return False
    
    def _get_node_context(self, node: ast.AST, lines: List[str], context_lines: int = 3) -> str:
        """Get code context around a node"""
        start = max(0, node.lineno - context_lines - 1)
        end = min(len(lines), node.lineno + context_lines)
        return '\n'.join(lines[start:end])


class LLMSecurityAnalyzer:
    """Uses LLM for context-aware security analysis"""
    
    def __init__(self):
        self.openai_key = os.getenv('OPENAI_API_KEY')
        self.anthropic_key = os.getenv('ANTHROPIC_API_KEY')
        
        if self.openai_key:
            openai.api_key = self.openai_key
            self.encoding = tiktoken.encoding_for_model("gpt-4")
        
        if self.anthropic_key:
            self.anthropic_client = Anthropic(api_key=self.anthropic_key)
            
    def analyze_with_llm(self, code_context: CodeContext, pattern_vulns: List[SecurityVulnerability]) -> List[SecurityVulnerability]:
        """Analyze code using LLM for deeper insights"""
        if not (self.openai_key or self.anthropic_key):
            console.print("[yellow]No LLM API keys found in environment variables[/yellow]")
            return []
            
        # Prepare prompt
        prompt = self._create_security_prompt(code_context, pattern_vulns)
        
        # Try OpenAI first, then Anthropic
        llm_analysis = None
        if self.openai_key:
            llm_analysis = self._analyze_with_openai(prompt)
        elif self.anthropic_key:
            llm_analysis = self._analyze_with_anthropic(prompt)
            
        if llm_analysis:
            return self._parse_llm_response(llm_analysis, code_context.file_path)
            
        return []
    
    def _create_security_prompt(self, context: CodeContext, existing_vulns: List[SecurityVulnerability]) -> str:
        """Create prompt for LLM security analysis"""
        prompt = f"""Analyze this code for security vulnerabilities that might not be caught by pattern matching.
Focus on:
1. Business logic flaws
2. Authentication/authorization issues
3. Race conditions
4. Information disclosure
5. Cryptographic weaknesses
6. Input validation issues

File: {context.file_path}
Imports: {', '.join(context.imports[:10]) if context.imports else 'None'}
Functions: {len(context.functions) if context.functions else 0}
Classes: {len(context.classes) if context.classes else 0}

Already detected vulnerabilities: {len(existing_vulns)}

Code (truncated to first 1500 chars):
```python
{context.content[:1500]}
```

Provide a JSON array of vulnerabilities with: severity, category, line_number, description, recommendation.
Only report actual vulnerabilities, not general code quality issues.
"""
        return prompt
    
    def _analyze_with_openai(self, prompt: str) -> Optional[str]:
        """Analyze using OpenAI GPT-4"""
        try:
            response = openai.chat.completions.create(
                model="gpt-4",
                messages=[
                    {"role": "system", "content": "You are a security expert analyzing code for vulnerabilities."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.2,
                max_tokens=1000
            )
            return response.choices[0].message.content
        except Exception as e:
            console.print(f"[yellow]OpenAI API error: {e}[/yellow]")
            return None
    
    def _analyze_with_anthropic(self, prompt: str) -> Optional[str]:
        """Analyze using Anthropic Claude"""
        try:
            response = self.anthropic_client.messages.create(
                model="claude-3-opus-20240229",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=1000,
                temperature=0.2
            )
            return response.content[0].text
        except Exception as e:
            console.print(f"[yellow]Anthropic API error: {e}[/yellow]")
            return None
    
    def _parse_llm_response(self, response: str, file_path: str) -> List[SecurityVulnerability]:
        """Parse LLM response into vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Extract JSON from response
            json_match = re.search(r'\[.*\]', response, re.DOTALL)
            if json_match:
                vulns_data = json.loads(json_match.group())
                
                for vuln in vulns_data:
                    # Normalize severity to uppercase
                    severity = vuln.get('severity', 'MEDIUM').upper()
                    if severity not in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                        severity = 'MEDIUM'
                        
                    vulnerability = SecurityVulnerability(
                        severity=severity,
                        category=vuln.get('category', 'Unknown'),
                        file_path=file_path,
                        line_number=vuln.get('line_number', 0),
                        code_snippet='',  # LLM doesn't have exact snippets
                        description=vuln.get('description', ''),
                        recommendation=vuln.get('recommendation', ''),
                        confidence=0.7,  # Lower confidence for LLM findings
                        cwe_id=None
                    )
                    vulnerabilities.append(vulnerability)
                    
        except Exception as e:
            console.print(f"[yellow]Error parsing LLM response: {e}[/yellow]")
            
        return vulnerabilities


class EmbeddingSecurityAnalyzer:
    """Uses embeddings to find similar vulnerabilities and zero-day patterns"""
    
    def __init__(self):
        self.embedding_dim = 1536  # OpenAI embedding dimension
        self.index = None
        self.vulnerability_db = []
        self.openai_key = os.getenv('OPENAI_API_KEY')
        
        if self.openai_key:
            openai.api_key = self.openai_key
            self._initialize_vulnerability_database()
    
    def _initialize_vulnerability_database(self):
        """Initialize database of known vulnerability patterns"""
        # In a real system, this would load from a comprehensive database
        known_patterns = [
            {
                'pattern': 'SQL injection through string concatenation in database queries',
                'severity': 'HIGH',
                'category': 'SQL Injection',
                'cwe_id': 'CWE-89'
            },
            {
                'pattern': 'Hardcoded API keys and secrets in source code',
                'severity': 'CRITICAL',
                'category': 'Hardcoded Secrets',
                'cwe_id': 'CWE-798'
            },
            {
                'pattern': 'Command injection through unsanitized user input in system calls',
                'severity': 'CRITICAL',
                'category': 'Command Injection',
                'cwe_id': 'CWE-78'
            },
            {
                'pattern': 'Insecure random number generation for cryptographic purposes',
                'severity': 'HIGH',
                'category': 'Weak Cryptography',
                'cwe_id': 'CWE-338'
            },
            {
                'pattern': 'XML external entity (XXE) injection vulnerability',
                'severity': 'HIGH',
                'category': 'XXE Injection',
                'cwe_id': 'CWE-611'
            },
            {
                'pattern': 'Server-side request forgery (SSRF) through user-controlled URLs',
                'severity': 'HIGH',
                'category': 'SSRF',
                'cwe_id': 'CWE-918'
            },
            {
                'pattern': 'Race condition in file operations without proper locking',
                'severity': 'MEDIUM',
                'category': 'Race Condition',
                'cwe_id': 'CWE-362'
            },
            {
                'pattern': 'Insufficient input validation leading to buffer overflow',
                'severity': 'CRITICAL',
                'category': 'Buffer Overflow',
                'cwe_id': 'CWE-120'
            }
        ]
        
        # Generate embeddings for known patterns
        if self.openai_key:
            embeddings = self._generate_embeddings([p['pattern'] for p in known_patterns])
            if embeddings is not None:
                self.vulnerability_db = known_patterns
                self._build_faiss_index(embeddings)
    
    def _generate_embeddings(self, texts: List[str]) -> Optional[np.ndarray]:
        """Generate embeddings for text using OpenAI"""
        try:
            response = openai.embeddings.create(
                model="text-embedding-ada-002",
                input=texts
            )
            embeddings = [e.embedding for e in response.data]
            return np.array(embeddings)
        except Exception as e:
            console.print(f"[yellow]Error generating embeddings: {e}[/yellow]")
            return None
    
    def _build_faiss_index(self, embeddings: np.ndarray):
        """Build FAISS index for similarity search"""
        self.index = faiss.IndexFlatL2(self.embedding_dim)
        self.index.add(embeddings.astype('float32'))
    
    def find_similar_vulnerabilities(self, code_snippet: str, threshold: float = 0.7) -> List[Dict]:
        """Find vulnerabilities similar to the code pattern"""
        if not self.index or not self.openai_key:
            return []
            
        # Generate embedding for code snippet
        embedding = self._generate_embeddings([code_snippet])
        if embedding is None:
            return []
            
        # Search for similar patterns
        k = min(5, len(self.vulnerability_db))
        distances, indices = self.index.search(embedding.astype('float32'), k)
        
        similar_vulns = []
        for i, (dist, idx) in enumerate(zip(distances[0], indices[0])):
            similarity = 1 / (1 + dist)  # Convert distance to similarity
            if similarity >= threshold:
                vuln = self.vulnerability_db[idx].copy()
                vuln['similarity'] = similarity
                similar_vulns.append(vuln)
                
        return similar_vulns


class AICodeSecurityAuditor:
    """Main security auditor that combines all analysis methods"""
    
    def __init__(self):
        self.pattern_matcher = SecurityPatternMatcher()
        self.ast_analyzer = ASTSecurityAnalyzer()
        self.llm_analyzer = LLMSecurityAnalyzer()
        self.embedding_analyzer = EmbeddingSecurityAnalyzer()
        self.console = Console()
        
    def audit_file(self, file_path: str) -> List[SecurityVulnerability]:
        """Audit a single file for security vulnerabilities"""
        self.console.print(f"\n[bold blue]Analyzing:[/bold blue] {file_path}")
        
        # Read file content
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
        except Exception as e:
            self.console.print(f"[red]Error reading file: {e}[/red]")
            return []
            
        all_vulnerabilities = []
        
        # 1. Pattern-based detection
        self.console.print("  🔍 Running pattern-based detection...")
        pattern_vulns = self.pattern_matcher.scan_code(content, file_path)
        all_vulnerabilities.extend(pattern_vulns)
        
        # 2. AST-based analysis (Python files only)
        if file_path.endswith('.py'):
            self.console.print("  🌳 Running AST analysis...")
            ast_vulns, code_context = self.ast_analyzer.analyze_python_ast(content, file_path)
            all_vulnerabilities.extend(ast_vulns)
            
            # 3. LLM-based analysis
            self.console.print("  🤖 Running AI-powered analysis...")
            llm_vulns = self.llm_analyzer.analyze_with_llm(code_context, pattern_vulns)
            all_vulnerabilities.extend(llm_vulns)
        
        # 4. Check for zero-day patterns using embeddings
        if len(content) < 5000:  # Limit for embedding analysis
            self.console.print("  🔮 Checking for zero-day patterns...")
            for i in range(0, len(content), 500):
                snippet = content[i:i+500]
                similar_vulns = self.embedding_analyzer.find_similar_vulnerabilities(snippet)
                for similar in similar_vulns:
                    if similar['similarity'] > 0.85:
                        vuln = SecurityVulnerability(
                            severity=similar['severity'],
                            category=f"{similar['category']} (Similar Pattern)",
                            file_path=file_path,
                            line_number=content[:i].count('\n') + 1,
                            code_snippet=snippet[:200],
                            description=f"Pattern similar to: {similar['pattern']}",
                            recommendation="Review code for similar vulnerability pattern",
                            confidence=similar['similarity'],
                            cwe_id=similar['cwe_id']
                        )
                        all_vulnerabilities.append(vuln)
        
        # Remove duplicates
        unique_vulns = self._deduplicate_vulnerabilities(all_vulnerabilities)
        
        return unique_vulns
    
    def audit_directory(self, directory: str, extensions: List[str] = None) -> Dict:
        """Audit all files in a directory"""
        if extensions is None:
            extensions = ['.py', '.js', '.java', '.cpp', '.c', '.go', '.rb', '.php']
            
        results = {
            'scan_timestamp': datetime.now().isoformat(),
            'directory': directory,
            'files_scanned': 0,
            'total_vulnerabilities': 0,
            'vulnerabilities_by_severity': {
                'CRITICAL': 0,
                'HIGH': 0,
                'MEDIUM': 0,
                'LOW': 0
            },
            'vulnerabilities_by_file': {},
            'summary': {}
        }
        
        # Find all files
        files_to_scan = []
        for ext in extensions:
            files_to_scan.extend(Path(directory).rglob(f'*{ext}'))
            
        self.console.print(f"\n[bold green]Found {len(files_to_scan)} files to scan[/bold green]")
        
        # Scan each file
        for file_path in files_to_scan:
            # Skip common non-source directories
            if any(skip in str(file_path) for skip in ['node_modules', '__pycache__', '.git', 'venv', '.env']):
                continue
                
            vulnerabilities = self.audit_file(str(file_path))
            
            if vulnerabilities:
                results['vulnerabilities_by_file'][str(file_path)] = vulnerabilities
                results['total_vulnerabilities'] += len(vulnerabilities)
                
                for vuln in vulnerabilities:
                    results['vulnerabilities_by_severity'][vuln.severity] += 1
                    
            results['files_scanned'] += 1
            
        # Generate summary
        results['summary'] = self._generate_summary(results)
        
        return results
    
    def _deduplicate_vulnerabilities(self, vulnerabilities: List[SecurityVulnerability]) -> List[SecurityVulnerability]:
        """Remove duplicate vulnerabilities"""
        unique = {}
        
        for vuln in vulnerabilities:
            # Create a hash based on file, line, and category
            key = f"{vuln.file_path}:{vuln.line_number}:{vuln.category}"
            
            if key not in unique or vuln.confidence > unique[key].confidence:
                unique[key] = vuln
                
        return list(unique.values())
    
    def _generate_summary(self, results: Dict) -> Dict:
        """Generate executive summary of findings"""
        total = results['total_vulnerabilities']
        critical = results['vulnerabilities_by_severity']['CRITICAL']
        high = results['vulnerabilities_by_severity']['HIGH']
        
        risk_score = min(100, (critical * 25) + (high * 10) + 
                         (results['vulnerabilities_by_severity']['MEDIUM'] * 3) +
                         (results['vulnerabilities_by_severity']['LOW'] * 1))
        
        return {
            'risk_score': risk_score,
            'risk_level': 'CRITICAL' if risk_score >= 75 else 'HIGH' if risk_score >= 50 else 'MEDIUM' if risk_score >= 25 else 'LOW',
            'requires_immediate_action': critical > 0 or high > 5,
            'top_categories': self._get_top_vulnerability_categories(results),
            'recommendations': self._generate_recommendations(results)
        }
    
    def _get_top_vulnerability_categories(self, results: Dict) -> List[Tuple[str, int]]:
        """Get top vulnerability categories"""
        category_counts = {}
        
        for vulns in results['vulnerabilities_by_file'].values():
            for vuln in vulns:
                category_counts[vuln.category] = category_counts.get(vuln.category, 0) + 1
                
        return sorted(category_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    
    def _generate_recommendations(self, results: Dict) -> List[str]:
        """Generate overall recommendations"""
        recommendations = []
        
        if results['vulnerabilities_by_severity']['CRITICAL'] > 0:
            recommendations.append("🚨 URGENT: Address all CRITICAL vulnerabilities immediately")
            
        if results['vulnerabilities_by_severity']['HIGH'] > 5:
            recommendations.append("⚠️ Schedule immediate security review for HIGH severity issues")
            
        categories = dict(self._get_top_vulnerability_categories(results))
        
        if 'Hardcoded Secrets' in categories:
            recommendations.append("🔐 Implement secrets management solution (e.g., HashiCorp Vault)")
            
        if 'SQL Injection' in categories:
            recommendations.append("💉 Review all database queries and use parameterized statements")
            
        if 'Command Injection' in categories:
            recommendations.append("🖥️ Audit all system command executions and sanitize inputs")
            
        recommendations.append("📚 Provide security training to development team")
        recommendations.append("🔄 Integrate security scanning into CI/CD pipeline")
        
        return recommendations
    
    def generate_report(self, results: Dict, output_format: str = 'console') -> Optional[str]:
        """Generate security audit report"""
        if output_format == 'console':
            self._print_console_report(results)
        elif output_format == 'json':
            return json.dumps(results, indent=2, default=str)
        elif output_format == 'html':
            return self._generate_html_report(results)
        elif output_format == 'markdown':
            return self._generate_markdown_report(results)
            
    def _print_console_report(self, results: Dict):
        """Print report to console"""
        self.console.print("\n" + "="*80)
        self.console.print("[bold cyan]AI CODE SECURITY AUDIT REPORT[/bold cyan]")
        self.console.print("="*80)
        
        # Summary
        summary = results['summary']
        panel_content = f"""
[bold]Risk Score:[/bold] {summary['risk_score']}/100
[bold]Risk Level:[/bold] {summary['risk_level']}
[bold]Files Scanned:[/bold] {results['files_scanned']}
[bold]Total Vulnerabilities:[/bold] {results['total_vulnerabilities']}
[bold]Immediate Action Required:[/bold] {'YES' if summary['requires_immediate_action'] else 'NO'}
"""
        
        self.console.print(Panel(panel_content, title="Executive Summary", border_style="bold green"))
        
        # Severity breakdown
        table = Table(title="Vulnerabilities by Severity")
        table.add_column("Severity", style="cyan", no_wrap=True)
        table.add_column("Count", style="magenta")
        table.add_column("Impact", style="yellow")
        
        for severity, count in results['vulnerabilities_by_severity'].items():
            impact = "🔴"*min(5, count) if severity in ['CRITICAL', 'HIGH'] else "🟡"*min(3, count)
            table.add_row(severity, str(count), impact)
            
        self.console.print(table)
        
        # Top categories
        if summary['top_categories']:
            self.console.print("\n[bold]Top Vulnerability Categories:[/bold]")
            for category, count in summary['top_categories']:
                self.console.print(f"  • {category}: {count}")
                
        # Recommendations
        self.console.print("\n[bold]Recommendations:[/bold]")
        for rec in summary['recommendations']:
            self.console.print(f"  {rec}")
            
        # Detailed findings
        if results['vulnerabilities_by_file']:
            self.console.print("\n[bold]Detailed Findings:[/bold]")
            
            for file_path, vulns in results['vulnerabilities_by_file'].items():
                self.console.print(f"\n[yellow]{file_path}[/yellow]")
                
                # Sort by severity
                sorted_vulns = sorted(vulns, key=lambda v: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].index(v.severity))
                
                for vuln in sorted_vulns[:5]:  # Show top 5 per file
                    severity_color = {
                        'CRITICAL': 'red',
                        'HIGH': 'orange',
                        'MEDIUM': 'yellow',
                        'LOW': 'green'
                    }.get(vuln.severity, 'white')
                    
                    self.console.print(f"  [{severity_color}]● {vuln.severity}[/{severity_color}] Line {vuln.line_number}: {vuln.category}")
                    self.console.print(f"    {vuln.description}")
                    self.console.print(f"    💡 {vuln.recommendation}")
                    
                if len(vulns) > 5:
                    self.console.print(f"  ... and {len(vulns) - 5} more vulnerabilities")
                    
    def _generate_html_report(self, results: Dict) -> str:
        """Generate HTML report"""
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>AI Code Security Audit Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background-color: #2c3e50; color: white; padding: 20px; }}
        .summary {{ background-color: #ecf0f1; padding: 20px; margin: 20px 0; }}
        .critical {{ color: #e74c3c; font-weight: bold; }}
        .high {{ color: #e67e22; font-weight: bold; }}
        .medium {{ color: #f39c12; }}
        .low {{ color: #27ae60; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #34495e; color: white; }}
        .vulnerability {{ margin: 10px 0; padding: 10px; border-left: 4px solid #3498db; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>AI Code Security Audit Report</h1>
        <p>Generated: {results['scan_timestamp']}</p>
    </div>
    
    <div class="summary">
        <h2>Executive Summary</h2>
        <p><strong>Risk Score:</strong> {results['summary']['risk_score']}/100</p>
        <p><strong>Risk Level:</strong> <span class="{results['summary']['risk_level'].lower()}">{results['summary']['risk_level']}</span></p>
        <p><strong>Files Scanned:</strong> {results['files_scanned']}</p>
        <p><strong>Total Vulnerabilities:</strong> {results['total_vulnerabilities']}</p>
    </div>
    
    <h2>Vulnerabilities by Severity</h2>
    <table>
        <tr>
            <th>Severity</th>
            <th>Count</th>
        </tr>
"""
        
        for severity, count in results['vulnerabilities_by_severity'].items():
            html += f"""
        <tr>
            <td class="{severity.lower()}">{severity}</td>
            <td>{count}</td>
        </tr>
"""
            
        html += """
    </table>
    
    <h2>Recommendations</h2>
    <ul>
"""
        
        for rec in results['summary']['recommendations']:
            html += f"        <li>{rec}</li>\n"
            
        html += """
    </ul>
    
    <h2>Detailed Findings</h2>
"""
        
        for file_path, vulns in results['vulnerabilities_by_file'].items():
            html += f"    <h3>{file_path}</h3>\n"
            
            for vuln in vulns:
                html += f"""
    <div class="vulnerability">
        <p><span class="{vuln.severity.lower()}">{vuln.severity}</span> - {vuln.category} (Line {vuln.line_number})</p>
        <p>{vuln.description}</p>
        <p><em>Recommendation:</em> {vuln.recommendation}</p>
    </div>
"""
                
        html += """
</body>
</html>
"""
        return html
    
    def _generate_markdown_report(self, results: Dict) -> str:
        """Generate Markdown report"""
        md = f"""# AI Code Security Audit Report

Generated: {results['scan_timestamp']}

## Executive Summary

- **Risk Score:** {results['summary']['risk_score']}/100
- **Risk Level:** {results['summary']['risk_level']}
- **Files Scanned:** {results['files_scanned']}
- **Total Vulnerabilities:** {results['total_vulnerabilities']}
- **Immediate Action Required:** {'YES' if results['summary']['requires_immediate_action'] else 'NO'}

## Vulnerabilities by Severity

| Severity | Count |
|----------|-------|
"""
        
        for severity, count in results['vulnerabilities_by_severity'].items():
            md += f"| {severity} | {count} |\n"
            
        md += "\n## Top Vulnerability Categories\n\n"
        
        for category, count in results['summary']['top_categories']:
            md += f"- {category}: {count}\n"
            
        md += "\n## Recommendations\n\n"
        
        for rec in results['summary']['recommendations']:
            md += f"- {rec}\n"
            
        md += "\n## Detailed Findings\n\n"
        
        for file_path, vulns in results['vulnerabilities_by_file'].items():
            md += f"### {file_path}\n\n"
            
            for vuln in vulns:
                md += f"**{vuln.severity}** - {vuln.category} (Line {vuln.line_number})\n"
                md += f"- {vuln.description}\n"
                md += f"- *Recommendation:* {vuln.recommendation}\n\n"
                
        return md


def main():
    """Main function"""
    console = Console()
    
    console.print("[bold cyan]🔒 AI Code Security Auditor[/bold cyan]")
    console.print("=" * 50)
    
    # Check for API keys
    if not (os.getenv('OPENAI_API_KEY') or os.getenv('ANTHROPIC_API_KEY')):
        console.print("[yellow]⚠️  No API keys found. LLM analysis will be skipped.[/yellow]")
        console.print("Set OPENAI_API_KEY or ANTHROPIC_API_KEY environment variables for full analysis.")
    
    # Create auditor
    auditor = AICodeSecurityAuditor()
    
    # Example: Audit current directory
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    
    if os.path.isfile(target):
        # Single file audit
        vulnerabilities = auditor.audit_file(target)
        results = {
            'scan_timestamp': datetime.now().isoformat(),
            'directory': os.path.dirname(target),
            'files_scanned': 1,
            'total_vulnerabilities': len(vulnerabilities),
            'vulnerabilities_by_severity': {
                'CRITICAL': sum(1 for v in vulnerabilities if v.severity == 'CRITICAL'),
                'HIGH': sum(1 for v in vulnerabilities if v.severity == 'HIGH'),
                'MEDIUM': sum(1 for v in vulnerabilities if v.severity == 'MEDIUM'),
                'LOW': sum(1 for v in vulnerabilities if v.severity == 'LOW')
            },
            'vulnerabilities_by_file': {target: vulnerabilities} if vulnerabilities else {},
            'summary': {}
        }
        results['summary'] = auditor._generate_summary(results)
    else:
        # Directory audit
        results = auditor.audit_directory(target)
    
    # Generate report
    auditor.generate_report(results, 'console')
    
    # Save JSON report
    with open('security_audit_report.json', 'w') as f:
        json.dump(results, f, indent=2, default=lambda x: asdict(x) if hasattr(x, '__dict__') else str(x))
    console.print("\n[green]✅ Full report saved to security_audit_report.json[/green]")
    
    # Save HTML report
    html_report = auditor.generate_report(results, 'html')
    if html_report:
        with open('security_audit_report.html', 'w', encoding='utf-8') as f:
            f.write(html_report)
        console.print("[green]✅ HTML report saved to security_audit_report.html[/green]")
    
    # Save Markdown report
    md_report = auditor.generate_report(results, 'markdown')
    if md_report:
        with open('security_audit_report.md', 'w', encoding='utf-8') as f:
            f.write(md_report)
        console.print("[green]✅ Markdown report saved to security_audit_report.md[/green]")


if __name__ == "__main__":
    main()
