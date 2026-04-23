FROM node:20-alpine

WORKDIR /app
COPY package.json ./
RUN npm install

COPY . .

ENV FLAG=CTF{pr0t0typ3_p0llut10n_t0_rc3_m4g1c}
EXPOSE 3000

CMD ["npm", "start"]
