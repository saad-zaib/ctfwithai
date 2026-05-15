FROM node:18.17-alpine

WORKDIR /app

# Copy package files
COPY package.json ./

# Install dependencies with exact versions
RUN npm install --legacy-peer-deps

# Copy application files
COPY . .

# Set flag as environment variable
ENV FLAG=CTF{RCE_1E1CC5C5}

# Build the Next.js application
RUN npm run build

# Expose port
EXPOSE 3002

# Start the application
CMD ["npm", "start"]
