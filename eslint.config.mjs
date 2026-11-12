import js from '@eslint/js';
import ts from 'typescript-eslint';

export default [
  { ignores: ['dist/**', 'node_modules/**', '.runtime/**'] },
  js.configs.recommended,
  ...ts.configs.recommended.map(config => ({ ...config, files: ['**/*.ts'] })),
  {
    files: ['**/*.ts', '**/*.mjs'],
    languageOptions: {
      globals: Object.fromEntries(['console', 'process', 'Buffer', 'URL', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'performance', 'structuredClone', 'AbortController', 'fetch', 'TextDecoder', 'TextEncoder'].map(name => [name, 'readonly']))
    },
    rules: { 'no-unused-vars': 'off' }
  },
  {
    files: ['**/*.ts'],
    rules: {
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
      '@typescript-eslint/no-explicit-any': 'error'
    }
  }
];
