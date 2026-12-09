/**
 * Storefront stylesheet (public/css/hv-public.css). Theme copied verbatim from the former inline
 * `tailwind.config` in partials/public-header.ejs so the compiled CSS matches the old Play-CDN output.
 * Rebuild after changing classes in views:  npm run build:css
 * @type {import('tailwindcss').Config}
 */
module.exports = {
  content: ['./src/views/**/*.ejs', './src/**/*.js'],
  theme: {
    extend: {
      colors: {
        brand: { DEFAULT: '#0064D2', hover: '#0052AD', dark: '#003B82', light: '#EBF4FF', tint: '#F2F7FE' },
        cta: { DEFAULT: '#FF5E1F', hover: '#E64A0E', light: '#FFF3EE' },
        ink: { primary: '#111827', secondary: '#4B5563', muted: '#6B7280', subtle: '#9CA3AF' },
        line: { DEFAULT: '#E5E7EB', strong: '#D1D5DB' },
        canvas: '#F5F7FA'
      },
      fontFamily: { sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'sans-serif'] },
      boxShadow: {
        card: '0 1px 3px rgba(17,24,39,0.06)',
        'card-hover': '0 10px 24px -4px rgba(17,24,39,0.10)',
        search: '0 8px 28px rgba(17,24,39,0.12)'
      }
    }
  },
  plugins: [require('@tailwindcss/forms'), require('@tailwindcss/typography')]
};
