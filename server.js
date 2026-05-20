const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static('public'));

// Gracefully connects to your running local MongoDB Shell instance
const mongoURI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/task_manager';
mongoose.connect(mongoURI)
  .then(() => console.log("MongoDB Connected Successfully"))
  .catch(err => console.error("DB Connection Error:", err));

// --- SCHEMAS & MODELS ---
const UserSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true }
});

const ProjectSchema = new mongoose.Schema({
  name: { type: String, required: true },
  admin: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  members: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }]
});

const TaskSchema = new mongoose.Schema({
  title: { type: String, required: true },
  description: String,
  dueDate: Date,
  priority: { type: String, enum: ['Low', 'Medium', 'High'], default: 'Medium' },
  status: { type: String, enum: ['To Do', 'In Progress', 'Done'], default: 'To Do' },
  project: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', required: true },
  assignedTo: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }
});

const User = mongoose.model('User', UserSchema);
const Project = mongoose.model('Project', ProjectSchema);
const Task = mongoose.model('Task', TaskSchema);

// --- AUTHENTICATION MIDDLEWARE ---
const auth = (req, res, next) => {
  const token = req.header('Authorization')?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No token, authorization denied' });
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'supersecretkey');
    req.user = decoded;
    next();
  } catch (err) { res.status(401).json({ error: 'Token is invalid' }); }
};

// --- RESTful APIs ---

// 1. User Authentication
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 8);
    const user = new User({ name, email, password: hashedPassword });
    await user.save();
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET || 'supersecretkey');
    res.status(201).json({ token, user: { id: user._id, name, email } });
  } catch (err) { res.status(400).json({ error: err.message }); }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET || 'supersecretkey');
    res.json({ token, user: { id: user._id, name: user.name, email } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// 2. Project Management
app.post('/api/projects', auth, async (req, res) => {
  try {
    const project = new Project({ name: req.body.name, admin: req.user.id, members: [req.user.id] });
    await project.save();
    res.status(201).json(project);
  } catch (err) { res.status(400).json({ error: err.message }); }
});

app.get('/api/projects', auth, async (req, res) => {
  const projects = await Project.find({ members: req.user.id }).populate('admin', 'name');
  res.json(projects);
});

// 3. Task Management & Access Rules
app.post('/api/tasks', auth, async (req, res) => {
  try {
    const { title, description, dueDate, priority, project } = req.body;
    const proj = await Project.findById(project);
    if (!proj || proj.admin.toString() !== req.user.id) {
      return res.status(403).json({ error: 'Access Denied: Only Project Admins can create tasks' });
    }
    const task = new Task({ title, description, dueDate, priority, project, assignedTo: req.user.id });
    await task.save();
    res.status(201).json(task);
  } catch (err) { res.status(400).json({ error: err.message }); }
});

app.get('/api/projects/:projectId/tasks', auth, async (req, res) => {
  const tasks = await Task.find({ project: req.params.projectId }).populate('assignedTo', 'name');
  res.json(tasks);
});

// 4. Dashboard Metrics Aggregation
app.get('/api/dashboard/metrics', auth, async (req, res) => {
  try {
    const totalTasks = await Task.countDocuments({});
    const todoCount = await Task.countDocuments({ status: 'To Do' });
    const inProgressCount = await Task.countDocuments({ status: 'In Progress' });
    const doneCount = await Task.countDocuments({ status: 'Done' });
    res.json({ totalTasks, todoCount, inProgressCount, doneCount });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));