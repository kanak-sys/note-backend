require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const zod = require('zod');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cors());

// ✅ Connect to MongoDB (removed deprecated options)
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('MongoDB connected'))
  .catch(err => console.error('MongoDB connection error:', err));

// User Schema
const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true }
});

// Note Schema
const noteSchema = new mongoose.Schema({
  title: { type: String, required: true },
  content: { type: String, required: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
const Note = mongoose.model('Note', noteSchema);

// Validation Schemas
const signupSchema = zod.object({
  name: zod.string().min(3),
  email: zod.string().email(),
  password: zod.string().min(6)
});

const loginSchema = zod.object({
  email: zod.string().email(),
  password: zod.string().min(6)
});

const noteSchemaZod = zod.object({
  title: zod.string().min(1, "Title is required"),
  content: zod.string().min(1, "Content is required")
});

// Authentication Middleware
const authenticate = async (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Authentication required' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = await User.findById(decoded.userId);
    next();
  } catch (err) {
    res.status(401).json({ message: 'Invalid token' });
  }
};

app.get("/",(req,res)=>{
    res.send("Api is Working");
})
// Auth Routes
app.post('/api/signup', async (req, res) => {
  try {
    const { success, data, error } = signupSchema.safeParse(req.body);
    if (!success) return res.status(400).json({ message: error.issues[0].message });

    const existingUser = await User.findOne({ email: data.email });
    if (existingUser) return res.status(400).json({ message: 'Email already exists' });

    const hashedPassword = await bcrypt.hash(data.password, 10);
    const user = new User({ name: data.name, email: data.email, password: hashedPassword });
    await user.save();

    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET, { expiresIn: '1h' });
    res.status(201).json({ token, userId: user._id, name: user.name });
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { success, data, error } = loginSchema.safeParse(req.body);
    if (!success) return res.status(400).json({ message: error.issues[0].message });

    const user = await User.findOne({ email: data.email });
    if (!user) return res.status(400).json({ message: 'Invalid credentials' });

    const validPassword = await bcrypt.compare(data.password, user.password);
    if (!validPassword) return res.status(400).json({ message: 'Invalid credentials' });

    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET, { expiresIn: '1h' });
    res.json({ token, userId: user._id, name: user.name });
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

// Note Routes
app.get('/api/notes', authenticate, async (req, res) => {
  try {
    const notes = await Note.find({ userId: req.user._id }).sort({ createdAt: -1 });
    res.json(notes);
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

app.post('/api/notes', authenticate, async (req, res) => {
  try {
    const { success, data, error } = noteSchemaZod.safeParse(req.body);
    if (!success) return res.status(400).json({ message: error.issues[0].message });

    const note = new Note({ title: data.title, content: data.content, userId: req.user._id });
    await note.save();
    res.status(201).json(note);
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

app.put('/api/notes/:id', authenticate, async (req, res) => {
  try {
    const { success, data, error } = noteSchemaZod.safeParse(req.body);
    if (!success) return res.status(400).json({ message: error.issues[0].message });

    const note = await Note.findOneAndUpdate(
      { _id: req.params.id, userId: req.user._id },
      { title: data.title, content: data.content },
      { new: true }
    );
    
    if (!note) return res.status(404).json({ message: 'Note not found' });
    res.json(note);
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

app.delete('/api/notes/:id', authenticate, async (req, res) => {
  try {
    const note = await Note.findOneAndDelete({ _id: req.params.id, userId: req.user._id });
    if (!note) return res.status(404).json({ message: 'Note not found' });
    res.json({ message: 'Note deleted' });
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
