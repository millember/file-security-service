import tseslint from "typescript-eslint";
import hooks from "eslint-plugin-react-hooks";
export default tseslint.config(
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}"],
    plugins: { "react-hooks": hooks },
    rules: {
      ...hooks.configs.recommended.rules,
      "no-restricted-imports": [
        "error",
        { patterns: ["**/app/*", "**/data/*"] },
      ],
    },
  },
  {
    files: ["src/app/**/*.{ts,tsx}", "src/data/**/*.{ts,tsx}"],
    rules: { "no-restricted-imports": "off" },
  },
  {
    files: ["src/data/**/*.ts"],
    rules: { "no-restricted-imports": ["error", { patterns: ["**/app/*"] }] },
  },
);
