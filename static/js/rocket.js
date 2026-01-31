/**
 * ROCKED v2.0 - 3D Rocket Animation
 * WebGL-style wireframe rocket with particles
 */

class Rocket3D {
    constructor(canvas) {
        this.canvas = canvas;
        this.ctx = canvas.getContext('2d');
        this.vertices = [];
        this.edges = [];
        this.particles = [];
        this.stars = [];
        this.angleY = 0;
        this.angleX = 15;
        this.animating = true;

        this.resize();
        this.generateRocket();
        this.generateStars(200);
        this.generateParticles(80);
        this.animate();

        window.addEventListener('resize', () => this.resize());
    }

    resize() {
        const rect = this.canvas.parentElement.getBoundingClientRect();
        this.canvas.width = rect.width;
        this.canvas.height = rect.height;
        this.cx = this.canvas.width / 2;
        this.cy = this.canvas.height / 2;
    }

    generateRocket() {
        this.vertices = [];
        this.edges = [];

        const bodyRadius = 12;
        const bodyHeight = 90;
        const noseHeight = 30;
        const segments = 12;

        // Body cylinder
        for (let i = 0; i < segments; i++) {
            const angle = (2 * Math.PI * i) / segments;
            const x = bodyRadius * Math.cos(angle);
            const z = bodyRadius * Math.sin(angle);
            this.vertices.push([x, bodyHeight / 2, z]);
            this.vertices.push([x, -bodyHeight / 2, z]);
        }

        // Nose cone rings
        for (let j = 1; j <= 5; j++) {
            const progress = j / 5;
            const r = bodyRadius * (1 - progress * 0.85);
            const y = -bodyHeight / 2 - (noseHeight * progress);
            for (let i = 0; i < segments; i++) {
                const angle = (2 * Math.PI * i) / segments;
                this.vertices.push([r * Math.cos(angle), y, r * Math.sin(angle)]);
            }
        }

        // Nose tip
        this.vertices.push([0, -bodyHeight / 2 - noseHeight, 0]);

        // Body edges
        for (let i = 0; i < segments; i++) {
            const ni = (i + 1) % segments;
            this.edges.push([i * 2, i * 2 + 1]);
            this.edges.push([i * 2, ni * 2]);
            this.edges.push([i * 2 + 1, ni * 2 + 1]);
        }

        // Nose edges
        const base = segments * 2;
        for (let j = 0; j < 5; j++) {
            for (let i = 0; i < segments; i++) {
                const ni = (i + 1) % segments;
                const idx = base + j * segments + i;
                const nidx = base + j * segments + ni;
                this.edges.push([idx, nidx]);
                if (j < 4) {
                    this.edges.push([idx, idx + segments]);
                }
            }
        }

        // Connect to tip
        const tipIdx = this.vertices.length - 1;
        const lastRing = base + 4 * segments;
        for (let i = 0; i < segments; i++) {
            if (lastRing + i < tipIdx) {
                this.edges.push([lastRing + i, tipIdx]);
            }
        }

        // Grid fins
        for (let f = 0; f < 4; f++) {
            const fa = (Math.PI / 2) * f;
            const bx = bodyRadius * Math.cos(fa);
            const bz = bodyRadius * Math.sin(fa);
            const ox = (bodyRadius + 15) * Math.cos(fa);
            const oz = (bodyRadius + 15) * Math.sin(fa);

            const v = this.vertices.length;
            this.vertices.push([bx, bodyHeight / 2 - 8, bz]);
            this.vertices.push([bx, bodyHeight / 2 + 10, bz]);
            this.vertices.push([ox, bodyHeight / 2 + 15, oz]);
            this.edges.push([v, v + 1], [v + 1, v + 2], [v + 2, v]);
        }

        // Landing legs
        for (let l = 0; l < 4; l++) {
            const la = (Math.PI / 2) * l + (Math.PI / 4);
            const lx = bodyRadius * Math.cos(la);
            const lz = bodyRadius * Math.sin(la);
            const ex = (bodyRadius + 20) * Math.cos(la);
            const ez = (bodyRadius + 20) * Math.sin(la);

            const v = this.vertices.length;
            this.vertices.push([lx, bodyHeight / 2 - 5, lz]);
            this.vertices.push([ex, bodyHeight / 2 + 22, ez]);
            this.edges.push([v, v + 1]);
        }
    }

    generateStars(count) {
        this.stars = [];
        for (let i = 0; i < count; i++) {
            this.stars.push({
                x: Math.random() * this.canvas.width,
                y: Math.random() * this.canvas.height,
                size: Math.random() * 2 + 0.5,
                speed: Math.random() * 0.5 + 0.1,
                phase: Math.random() * Math.PI * 2
            });
        }
    }

    generateParticles(count) {
        this.particles = [];
        for (let i = 0; i < count; i++) {
            this.particles.push(this.createParticle());
        }
    }

    createParticle() {
        const angle = Math.random() * Math.PI * 2;
        const spread = Math.random() * 10;
        return {
            x: spread * Math.cos(angle),
            y: 45 + Math.random() * 40,
            z: spread * Math.sin(angle),
            speed: Math.random() * 2 + 1,
            life: Math.random(),
            size: Math.random() * 3 + 1
        };
    }

    rotatePoint(p) {
        let [x, y, z] = p;

        // Rotate around Y
        const cy = Math.cos(this.angleY);
        const sy = Math.sin(this.angleY);
        const xr = x * cy - z * sy;
        const zr = x * sy + z * cy;

        // Rotate around X
        const cx = Math.cos(this.angleX * Math.PI / 180);
        const sx = Math.sin(this.angleX * Math.PI / 180);
        const yr = y * cx - zr * sx;
        const zf = y * sx + zr * cx;

        return [xr, yr, zf];
    }

    project(p, scale = 2.5) {
        const [x, y, z] = p;
        const dist = 250;
        const f = dist / (dist + z);
        return [
            this.cx + x * scale * f,
            this.cy + y * scale * f,
            z
        ];
    }

    update() {
        this.angleY += 0.015;

        // Update particles
        for (let p of this.particles) {
            p.y += p.speed;
            p.life -= 0.015;
            if (p.life <= 0 || p.y > 100) {
                Object.assign(p, this.createParticle());
            }
        }
    }

    draw() {
        const ctx = this.ctx;
        ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);

        // Draw stars
        const time = Date.now() / 1000;
        for (let star of this.stars) {
            const twinkle = 0.5 + 0.5 * Math.sin(time * 2 + star.phase);
            const alpha = star.size / 3 * twinkle;
            ctx.fillStyle = `rgba(200, 220, 255, ${alpha})`;
            ctx.beginPath();
            ctx.arc(star.x, star.y, star.size, 0, Math.PI * 2);
            ctx.fill();
        }

        // Project and sort edges by depth
        const projectedVerts = this.vertices.map(v => this.project(this.rotatePoint(v)));

        const edgesWithDepth = this.edges.map(([i, j]) => {
            const p1 = projectedVerts[i];
            const p2 = projectedVerts[j];
            return { p1, p2, z: (p1[2] + p2[2]) / 2 };
        }).sort((a, b) => b.z - a.z);

        // Draw edges
        for (let { p1, p2, z } of edgesWithDepth) {
            const depth = Math.max(0.2, Math.min(1, 1 - (z + 50) / 120));
            const g = Math.floor(255 * depth);
            const b = Math.floor(136 * depth);

            ctx.strokeStyle = `rgb(0, ${g}, ${b})`;
            ctx.lineWidth = depth * 1.5;
            ctx.beginPath();
            ctx.moveTo(p1[0], p1[1]);
            ctx.lineTo(p2[0], p2[1]);
            ctx.stroke();
        }

        // Draw vertices
        for (let [px, py, z] of projectedVerts) {
            const depth = Math.max(0.3, Math.min(1, 1 - (z + 50) / 120));
            const size = 2 * depth;
            ctx.fillStyle = `rgba(0, 255, 136, ${depth})`;
            ctx.beginPath();
            ctx.arc(px, py, size, 0, Math.PI * 2);
            ctx.fill();
        }

        // Draw exhaust particles
        for (let p of this.particles) {
            const rotated = this.rotatePoint([p.x, p.y, p.z]);
            const [px, py] = this.project(rotated);
            const size = p.size * p.life;

            const r = Math.floor(255 * p.life);
            const g = Math.floor(150 + 100 * (1 - p.life));
            const b = Math.floor(50 * (1 - p.life));

            ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${p.life})`;
            ctx.beginPath();
            ctx.arc(px, py, size, 0, Math.PI * 2);
            ctx.fill();
        }

        // Draw scan line effect
        const scanY = (Date.now() / 20) % this.canvas.height;
        ctx.strokeStyle = 'rgba(0, 255, 136, 0.1)';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(0, scanY);
        ctx.lineTo(this.canvas.width, scanY);
        ctx.stroke();
    }

    animate() {
        if (!this.animating) return;

        this.update();
        this.draw();
        requestAnimationFrame(() => this.animate());
    }

    stop() {
        this.animating = false;
    }

    start() {
        if (!this.animating) {
            this.animating = true;
            this.animate();
        }
    }
}

// Initialize when canvas is available
document.addEventListener('DOMContentLoaded', () => {
    const canvas = document.getElementById('rocketCanvas');
    if (canvas) {
        new Rocket3D(canvas);
    }
});
