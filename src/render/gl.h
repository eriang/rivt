#pragma once
//
// Cross-platform GL header. Linux pulls in GL/gl.h with GL_GLEXT_PROTOTYPES
// so the 3.x core entry points are linked from libGL. macOS exposes GL 3.2/4.1
// core via OpenGL/gl3.h, iOS has OpenGL ES 3.0. The renderer uses only what
// they share; shaders start with RIVT_GLSL_HEADER for the dialect.
//

#ifdef __APPLE__
  #include <TargetConditionals.h>
#endif

#if defined(__APPLE__) && TARGET_OS_IPHONE
  #include <OpenGLES/ES3/gl.h>
  #define RIVT_GLSL_HEADER "#version 300 es\nprecision highp float;\n"
#elif defined(__APPLE__)
  #include <OpenGL/gl3.h>
#else
  #ifndef GL_GLEXT_PROTOTYPES
    #define GL_GLEXT_PROTOTYPES
  #endif
  #include <GL/gl.h>
#endif

#ifndef RIVT_GLSL_HEADER
  #define RIVT_GLSL_HEADER "#version 330 core\n"
#endif
