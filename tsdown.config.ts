import { defineConfig } from 'tsdown'

export default defineConfig([
  {
    name: 'dsh-auth-host',
    entry: ['src/index.ts'],
    outDir: 'lib',
    format: ['esm'],
    platform: 'node',
    target: 'es2024',
    fixedExtension: false,
    tsconfig: 'tsconfig.json',
    dts: true,
    clean: false,
    deps: {
      neverBundle: [/^@deepseek-ai\/cordis(?:\/|$)/, /^@deepseek-ai\/schemastery(?:\/|$)/],
    },
  },
  {
    name: 'dsh-auth-client',
    entry: { client: 'src/client/index.ts' },
    outDir: 'lib',
    format: ['cjs'],
    platform: 'browser',
    target: 'es2024',
    tsconfig: 'tsconfig.client.json',
    fixedExtension: false,
    dts: false,
    clean: false,
    deps: {
      neverBundle: ['react', 'react/jsx-runtime'],
    },
    outputOptions: {
      entryFileNames: '[name].js',
      exports: 'named',
      intro: 'window.__ModuleLoader__.load({ id: "dsh-auth", factory: (require) => {\nvar module = { exports: {} };\nvar exports = module.exports;',
      outro: 'return module.exports;\n} });',
    },
  },
])
