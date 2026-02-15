const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const multer = require('multer');

const app = express();
const PORT = 3000;

// JWT Secret Key
const JWT_SECRET = 'modeshop_secret_key_2024';

// Middleware
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Serve static files from public directory
app.use(express.static(path.join(__dirname, 'public')));

// Serve uploaded files
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Configure multer for image uploads
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        const uploadDir = path.join(__dirname, 'uploads');
        if (!fs.existsSync(uploadDir)) {
            fs.mkdirSync(uploadDir, { recursive: true });
        }
        cb(null, uploadDir);
    },
    filename: function (req, file, cb) {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, uniqueSuffix + path.extname(file.originalname));
    }
});

const upload = multer({ 
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024 }, // 5MB limit
    fileFilter: function (req, file, cb) {
        const allowedTypes = /jpeg|jpg|png|gif|webp/;
        const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
        const mimetype = allowedTypes.test(file.mimetype);
        if (extname && mimetype) {
            return cb(null, true);
        }
        cb(new Error('Seuls les fichiers images sont autorisés (jpeg, jpg, png, gif, webp)'));
    }
});

// Serve index.html at root
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/index.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// File paths for database
const ARTICLES_FILE = path.join(__dirname, 'data', 'articles.json');
const USERS_FILE = path.join(__dirname, 'data', 'users.json');
const PRODUCTS_FILE = path.join(__dirname, 'data', 'products.json');
const ORDERS_FILE = path.join(__dirname, 'data', 'orders.json');
const CATEGORIES_FILE = path.join(__dirname, 'data', 'categories.json');
const COMMENTS_FILE = path.join(__dirname, 'data', 'comments.json');

// Helper functions for file-based storage
function readFromFile(filePath, defaultValue = []) {
    try {
        if (fs.existsSync(filePath)) {
            const data = fs.readFileSync(filePath, 'utf8');
            return JSON.parse(data);
        }
    } catch (error) {
        console.error(`Error reading from ${filePath}:`, error);
    }
    return defaultValue;
}

function writeToFile(filePath, data) {
    try {
        fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
    } catch (error) {
        console.error(`Error writing to ${filePath}:`, error);
    }
}

// Password hashing
function hashPassword(password) {
    return crypto.createHash('sha256').update(password).digest('hex');
}

function verifyPassword(password, hash) {
    return hashPassword(password) === hash;
}

// JWT Authentication Middleware
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ message: 'Authentification requise' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ message: 'Token invalide ou expiré' });
        }
        req.user = user;
        next();
    });
}

// Optional auth middleware (doesn't fail if no token)
function optionalAuth(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (token) {
        jwt.verify(token, JWT_SECRET, (err, user) => {
            if (!err) {
                req.user = user;
            }
        });
    }
    next();
}

// ==================== INITIALIZE DATA FILES ====================

const dataFiles = [ARTICLES_FILE, USERS_FILE, PRODUCTS_FILE, ORDERS_FILE, CATEGORIES_FILE, COMMENTS_FILE];
dataFiles.forEach(file => {
    if (!fs.existsSync(file)) {
        const defaultData = file === CATEGORIES_FILE ? [] : [];
        writeToFile(file, defaultData);
    }
});

// Create uploads directory if it doesn't exist
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
    fs.mkdirSync(uploadsDir, { recursive: true });
}

// Load data from files
let users = readFromFile(USERS_FILE, []);
let products = readFromFile(PRODUCTS_FILE, []);
let orders = readFromFile(ORDERS_FILE, []);
let articles = readFromFile(ARTICLES_FILE, []);
let categories = readFromFile(CATEGORIES_FILE, []);
let comments = readFromFile(COMMENTS_FILE, []);

// ==================== AUTH ROUTES ====================

// Register
app.post('/api/register', (req, res) => {
    const { nom, prenom, numero, address, password } = req.body;

    if (!numero || !password || !nom) {
        return res.status(400).json({ message: 'Numéro, nom et mot de passe requis' });
    }

    const existingUser = users.find(user => user.numero === numero);
    if (existingUser) {
        return res.status(400).json({ message: 'Utilisateur déjà existant' });
    }

    const user = {
        id: Date.now(),
        nom,
        prenom: prenom || '',
        numero,
        address: address || '',
        password: hashPassword(password),
        role: 'user',
        dateInscription: new Date().toISOString()
    };

    users.push(user);
    writeToFile(USERS_FILE, users);

    const token = jwt.sign(
        { id: user.id, numero: user.numero, role: user.role },
        JWT_SECRET,
        { expiresIn: '7d' }
    );

    res.status(201).json({
        message: 'Inscription réussie',
        token,
        user: {
            id: user.id,
            nom: user.nom,
            prenom: user.prenom,
            numero: user.numero,
            role: user.role
        }
    });
});

// Login
app.post('/api/login', (req, res) => {
    const { numero, password } = req.body;

    if (!numero || !password) {
        return res.status(400).json({ message: 'Numéro et mot de passe requis' });
    }

    const user = users.find(user => user.numero === numero);
    if (!user || !verifyPassword(password, user.password)) {
        return res.status(401).json({ message: 'Identifiants invalides' });
    }

    const token = jwt.sign(
        { id: user.id, numero: user.numero, role: user.role },
        JWT_SECRET,
        { expiresIn: '7d' }
    );

    res.json({
        message: 'Connexion réussie',
        token,
        user: {
            id: user.id,
            nom: user.nom,
            prenom: user.prenom,
            numero: user.numero,
            role: user.role
        }
    });
});

// Get current user
app.get('/api/me', authenticateToken, (req, res) => {
    const user = users.find(u => u.id === req.user.id);
    if (!user) {
        return res.status(404).json({ message: 'Utilisateur non trouvé' });
    }
    res.json({
        id: user.id,
        nom: user.nom,
        prenom: user.prenom,
        numero: user.numero,
        role: user.role
    });
});

// ==================== CATEGORIES ROUTES ====================

// Get all categories
app.get('/api/categories', (req, res) => {
    const categories = readFromFile(CATEGORIES_FILE, []);
    res.json(categories);
});

// Create category (admin only)
app.post('/api/categories', authenticateToken, (req, res) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ message: 'Accès refusé' });
    }

    const { name, description, color } = req.body;

    if (!name) {
        return res.status(400).json({ message: 'Nom de catégorie requis' });
    }

    const categories = readFromFile(CATEGORIES_FILE, []);
    
    const newCategory = {
        id: Date.now(),
        name,
        slug: name.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        description: description || '',
        color: color || '#666666'
    };

    categories.push(newCategory);
    writeToFile(CATEGORIES_FILE, categories);

    res.status(201).json({
        message: 'Catégorie créée avec succès',
        category: newCategory
    });
});

// ==================== ARTICLES ROUTES ====================

// Get all articles (with pagination and search)
app.get('/api/articles', optionalAuth, (req, res) => {
    let articles = readFromFile(ARTICLES_FILE, []);
    
    // Search functionality
    const { q, category, page = 1, limit = 10 } = req.query;
    
    // Filter by search query
    if (q) {
        const searchTerm = q.toLowerCase();
        articles = articles.filter(article => 
            article.title.toLowerCase().includes(searchTerm) ||
            article.content.toLowerCase().includes(searchTerm) ||
            article.author.toLowerCase().includes(searchTerm)
        );
    }
    
    // Filter by category
    if (category) {
        articles = articles.filter(article => article.category === category);
    }
    
    // Sort by date (newest first)
    articles.sort((a, b) => new Date(b.datePublication) - new Date(a.datePublication));
    
    // Pagination
    const pageNum = parseInt(page);
    const limitNum = parseInt(limit);
    const startIndex = (pageNum - 1) * limitNum;
    const endIndex = startIndex + limitNum;
    
    const paginatedArticles = articles.slice(startIndex, endIndex);
    
    // Get categories for each article
    const categories = readFromFile(CATEGORIES_FILE, []);
    const articlesWithCategories = paginatedArticles.map(article => ({
        ...article,
        categoryInfo: categories.find(c => c.id == article.category) || null,
        commentCount: comments.filter(c => c.articleId == article.id).length
    }));
    
    res.json({
        articles: articlesWithCategories,
        total: articles.length,
        page: pageNum,
        totalPages: Math.ceil(articles.length / limitNum)
    });
});

// Get single article
app.get('/api/articles/:id', optionalAuth, (req, res) => {
    const articles = readFromFile(ARTICLES_FILE, []);
    const article = articles.find(a => a.id == req.params.id);
    
    if (!article) {
        return res.status(404).json({ message: 'Article non trouvé' });
    }
    
    const categories = readFromFile(CATEGORIES_FILE, []);
    const articleComments = comments.filter(c => c.articleId == article.id);
    
    res.json({
        ...article,
        categoryInfo: categories.find(c => c.id == article.category) || null,
        comments: articleComments,
        commentCount: articleComments.length
    });
});

// Create article (with optional image upload)
app.post('/api/articles', authenticateToken, upload.single('image'), (req, res) => {
    const { title, content, author, category } = req.body;

    if (!title || !content) {
        return res.status(400).json({ message: 'Titre et contenu requis' });
    }

    const articles = readFromFile(ARTICLES_FILE, []);

    const newArticle = {
        id: Date.now(),
        title: title.substring(0, 200),
        content: content.substring(0, 5000),
        author: author ? author.substring(0, 100) : 'Anonyme',
        category: category || null,
        image: req.file ? `/uploads/${req.file.filename}` : null,
        datePublication: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        createdBy: req.user.id
    };

    articles.push(newArticle);
    writeToFile(ARTICLES_FILE, articles);

    res.status(201).json({
        message: 'Article publié avec succès',
        article: newArticle
    });
});

// Update article
app.put('/api/articles/:id', authenticateToken, upload.single('image'), (req, res) => {
    const articles = readFromFile(ARTICLES_FILE, []);
    const articleIndex = articles.findIndex(a => a.id == req.params.id);

    if (articleIndex === -1) {
        return res.status(404).json({ message: 'Article non trouvé' });
    }

    const article = articles[articleIndex];

    // Check if user is owner or admin
    if (article.createdBy !== req.user.id && req.user.role !== 'admin') {
        return res.status(403).json({ message: 'Vous n\'êtes pas autorisé à modifier cet article' });
    }

    const { title, content, author, category } = req.body;

    // Update article
    articles[articleIndex] = {
        ...article,
        title: title ? title.substring(0, 200) : article.title,
        content: content ? content.substring(0, 5000) : article.content,
        author: author ? author.substring(0, 100) : article.author,
        category: category || article.category,
        image: req.file ? `/uploads/${req.file.filename}` : article.image,
        updatedAt: new Date().toISOString()
    };

    writeToFile(ARTICLES_FILE, articles);

    res.json({
        message: 'Article mis à jour avec succès',
        article: articles[articleIndex]
    });
});

// Delete article
app.delete('/api/articles/:id', authenticateToken, (req, res) => {
    const articles = readFromFile(ARTICLES_FILE, []);
    const articleIndex = articles.findIndex(a => a.id == req.params.id);

    if (articleIndex === -1) {
        return res.status(404).json({ message: 'Article non trouvé' });
    }

    const article = articles[articleIndex];

    // Check if user is owner or admin
    if (article.createdBy !== req.user.id && req.user.role !== 'admin') {
        return res.status(403).json({ message: 'Vous n\'êtes pas autorisé à supprimer cet article' });
    }

    // Delete associated image
    if (article.image) {
        const imagePath = path.join(__dirname, article.image);
        if (fs.existsSync(imagePath)) {
            fs.unlinkSync(imagePath);
        }
    }

    // Delete associated comments
    const allComments = readFromFile(COMMENTS_FILE, []);
    const filteredComments = allComments.filter(c => c.articleId != article.id);
    writeToFile(COMMENTS_FILE, filteredComments);

    // Delete article
    articles.splice(articleIndex, 1);
    writeToFile(ARTICLES_FILE, articles);

    res.json({ message: 'Article supprimé avec succès' });
});

// ==================== COMMENTS ROUTES ====================

// Get comments for an article
app.get('/api/articles/:id/comments', (req, res) => {
    const articleComments = comments.filter(c => c.articleId == req.params.id);
    // Sort by date (newest first)
    articleComments.sort((a, b) => new Date(b.date) - new Date(a.date));
    res.json(articleComments);
});

// Add comment to an article
app.post('/api/articles/:id/comments', authenticateToken, (req, res) => {
    const { content } = req.body;

    if (!content) {
        return res.status(400).json({ message: 'Contenu du commentaire requis' });
    }

    // Check if article exists
    const articles = readFromFile(ARTICLES_FILE, []);
    const article = articles.find(a => a.id == req.params.id);

    if (!article) {
        return res.status(404).json({ message: 'Article non trouvé' });
    }

    const allComments = readFromFile(COMMENTS_FILE, []);

    const newComment = {
        id: Date.now(),
        articleId: parseInt(req.params.id),
        userId: req.user.id,
        userName: req.user.nom,
        content: content.substring(0, 1000),
        date: new Date().toISOString()
    };

    allComments.push(newComment);
    writeToFile(COMMENTS_FILE, allComments);

    res.status(201).json({
        message: 'Commentaire ajouté avec succès',
        comment: newComment
    });
});

// Delete comment
app.delete('/api/comments/:id', authenticateToken, (req, res) => {
    const allComments = readFromFile(COMMENTS_FILE, []);
    const commentIndex = allComments.findIndex(c => c.id == req.params.id);

    if (commentIndex === -1) {
        return res.status(404).json({ message: 'Commentaire non trouvé' });
    }

    const comment = allComments[commentIndex];

    // Check if user is owner or admin
    if (comment.userId !== req.user.id && req.user.role !== 'admin') {
        return res.status(403).json({ message: 'Vous n\'êtes pas autorisé à supprimer ce commentaire' });
    }

    allComments.splice(commentIndex, 1);
    writeToFile(COMMENTS_FILE, allComments);

    res.json({ message: 'Commentaire supprimé avec succès' });
});

// ==================== PRODUCTS ROUTES ====================

// Get all products (PUBLIC)
app.get('/api/products', (req, res) => {
    res.json(products);
});

// Add product (authenticated)
app.post('/api/products', authenticateToken, (req, res) => {
    const { name, price, image, description, categorie, vendeurCompte, vendeurLocalisation } = req.body;

    if (!name || !price) {
        return res.status(400).json({ message: 'Nom et prix requis' });
    }

    const product = {
        id: Date.now(),
        name,
        price: parseFloat(price),
        image: image || 'https://via.placeholder.com/250x250?text=Produit',
        description: description || '',
        categorie: categorie || 'General',
        vendeur: req.user.id,
        vendeurNom: req.user.nom,
        vendeurCompte: vendeurCompte || '',
        vendeurLocalisation: vendeurLocalisation || '',
        datePublication: new Date().toISOString(),
        isActive: true
    };

    products.push(product);
    writeToFile(PRODUCTS_FILE, products);

    res.status(201).json({
        message: 'Produit ajouté avec succès',
        product
    });
});

// Get user's products (authenticated)
app.get('/api/my-products', authenticateToken, (req, res) => {
    const userProducts = products.filter(product => product.vendeur === req.user.id);
    res.json(userProducts);
});

// Delete product (owner only)
app.delete('/api/products/:id', authenticateToken, (req, res) => {
    const productIndex = products.findIndex(
        product => product.id == req.params.id && product.vendeur == req.user.id
    );

    if (productIndex === -1) {
        return res.status(404).json({ message: 'Produit non trouvé' });
    }

    products.splice(productIndex, 1);
    writeToFile(PRODUCTS_FILE, products);
    res.json({ message: 'Produit supprimé avec succès' });
});

// ==================== ORDERS ROUTES ====================

// Create order
app.post('/api/orders', (req, res) => {
    const { utilisateurId, articles, total, methodePaiement, numeroPaiement, nomCompte } = req.body;

    const order = {
        id: Date.now(),
        utilisateurId,
        articles,
        total,
        date: new Date().toISOString(),
        statut: 'En attente',
        methodePaiement,
        numeroPaiement,
        nomCompte
    };

    orders.push(order);
    writeToFile(ORDERS_FILE, orders);

    res.status(201).json({
        message: 'Commande passée avec succès',
        order
    });
});

// Get user's orders (authenticated)
app.get('/api/orders', authenticateToken, (req, res) => {
    const userOrders = orders.filter(order => order.utilisateurId == req.user.id);
    res.json(userOrders);
});

// Get all orders (admin)
app.get('/api/all-orders', authenticateToken, (req, res) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ message: 'Accès refusé' });
    }
    res.json(orders);
});

// ==================== ERROR HANDLING ====================

app.use((err, req, res, next) => {
    console.error(err.stack);
    if (err.message && err.message.includes('Seuls les fichiers images')) {
        return res.status(400).json({ message: err.message });
    }
    res.status(500).json({ message: 'Une erreur est survenue!' });
});

app.use((req, res) => {
    res.status(404).json({ message: 'Route non trouvée' });
});

// Start server
app.listen(PORT, () => {
    console.log(`========================================`);
    console.log(`✅ Serveur démarré sur http://localhost:${PORT}`);
    console.log(`✅ Ouvrez http://localhost:${PORT}/`);
    console.log(`========================================`);
    console.log(`📝 Fonctionnalités disponibles:`);
    console.log(`   - Articles CRUD complet`);
    console.log(`   - Système de commentaires`);
    console.log(`   - Catégories/Tags`);
    console.log(`   - Upload d'images`);
    console.log(`   - Authentification utilisateur`);
    console.log(`   - Recherche d'articles`);
    console.log(`   - Pagination`);
    console.log(`========================================`);
});

module.exports = app;
