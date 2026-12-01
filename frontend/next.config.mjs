import { createRequire } from 'module';

const require = createRequire(import.meta.url);

/** @type {import('next').NextConfig} */
const nextConfig = {
  // Produces a self-contained server in .next/standalone for the Docker image.
  output: "standalone",
  poweredByHeader: false,
};

export default nextConfig;
