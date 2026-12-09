/**
 * Back-office stylesheet (public/css/hv-admin.css). Theme copied verbatim from the former inline
 * `tailwind.config` in partials/admin-header.ejs. Rebuild after changing classes:  npm run build:css
 * @type {import('tailwindcss').Config}
 */
module.exports = {
  content: ['./src/views/**/*.ejs', './src/**/*.js'],
  theme: {
    extend: {
      colors: {
        accent: { DEFAULT: '#0052CC', hover: '#0747A6', tint: '#EEF4FF' },
        ink: { DEFAULT: '#0A2540', secondary: '#425466', muted: '#697386' },
        surface: { canvas: '#FFFFFF', rail: '#F8F9FB', subtle: '#F6F8FA' },
        hairline: '#E3E8EE'
      },
      fontFamily: { sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'sans-serif'] }
    }
  },
  plugins: [require('@tailwindcss/forms')]
};
