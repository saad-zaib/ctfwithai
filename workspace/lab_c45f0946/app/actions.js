'use server';

// Flag stored in server-side context - accessible via RCE
const SECRET_FLAG = process.env.FLAG || 'CTF{RCE_1E1CC5C5}';

export async function updateProfile(formData) {
  // This server action is vulnerable to CVE-2025-55182 (React2Shell)
  // The vulnerability exists in React's RSC deserialization layer,
  // specifically in the reviveModel function which unsafely calls
  // value.hasOwnProperty(i) on attacker-controlled objects.
  // 
  // The exploit happens BEFORE this function is even called, during
  // the deserialization of the multipart form data when the Next-Action
  // header is present. The malicious payload traverses the prototype
  // chain to reach Function.constructor and execute arbitrary code.
  
  const username = formData.get('username');
  const email = formData.get('email');
  const bio = formData.get('bio');
  const github = formData.get('github');
  const skills = formData.get('skills');
  
  // Simulate profile update processing
  console.log('Profile update received:', {
    username,
    email,
    bio: bio?.substring(0, 50),
    github,
    skills
  });
  
  // Simulate some processing delay
  await new Promise(resolve => setTimeout(resolve, 100));
  
  if (!username || !email) {
    return {
      success: false,
      message: 'Username and email are required fields.'
    };
  }
  
  return {
    success: true,
    message: `Profile successfully updated for ${username}! Your changes are now live.`
  };
}

// Additional server action to demonstrate multiple entry points
export async function submitFeedback(formData) {
  const feedback = formData.get('feedback');
  const rating = formData.get('rating');
  
  console.log('Feedback received:', { feedback, rating });
  
  await new Promise(resolve => setTimeout(resolve, 50));
  
  return {
    success: true,
    message: 'Thank you for your feedback! We appreciate your input.'
  };
}
