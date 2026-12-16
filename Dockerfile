FROM nginx:alpine

# Serve the static site from Nginx's default html directory
WORKDIR /usr/share/nginx/html

# Copy repository contents into the container
COPY . .

# Use bundled credits and image for offline usage (the dataset is already local)
RUN sed -i "s|https://api.github.com/repos/renniepak/CSPBypass/contents/credits.txt?ref=main|credits.txt|g" script.js
RUN sed -i "s|https://cspbypass.com/cspbypass.png|cspbypass.png|g" index.html

EXPOSE 80

# Run Nginx in the foreground so the container keeps running
CMD ["nginx", "-g", "daemon off;"]
