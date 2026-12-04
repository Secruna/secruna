FROM node:22-slim
# RUN gemini --yolo -p 'old step'
RUN npm install -g @anthropic-ai/claude-code
RUN claude --dangerously-skip-permissions -p 'run the lint fixes'
